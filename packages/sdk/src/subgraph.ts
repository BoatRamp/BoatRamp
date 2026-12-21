// `@boatramp/sdk/subgraph` — serve a GraphQL federation SUBGRAPH from a handler (parity with the
// Rust SDK's `subgraph` module: the same API, the same execution and authorization rules).
//
// boatramp's federation gateway composes the project's subgraphs into one supergraph and sends each
// subgraph its part of a query: root fields, and `_entities(representations: …)` fetches resolving
// entities by their `@key`. Declare the route with `subgraph: true` (the manifest's `subgraph`
// marker): a deploy then introspects `{ _service { sdl } }` and registers the subgraph.
//
//   import { handler } from "@boatramp/sdk";
//   import { Subgraph } from "@boatramp/sdk/subgraph";
//
//   const sg = new Subgraph(SDL)
//     .query("users", () => [{ id: "1", name: "Alice" }])
//     .entity("User", (_ctx, repr) => ({ id: repr.id, name: "Alice" }))
//     .authorize("User.email", "role(staff)");
//   handler({ route: "POST /", authorize: "public", subgraph: true }, (ctx, req) => sg.serve(ctx, req));
//
// Resolvers return plain JSON (or a Promise of it); nested fields are read from it (or computed by
// a `field` resolver). Only what the query selects AND the schema declares is returned: a composite
// field must have a selection, a leaf field returns a leaf value, and a resolver's extra keys never
// reach the client. Aliases, fragments, `@skip` / `@include`, variables and GraphQL null propagation
// are applied.
//
// Authorization: `authorize("Type.field" | "Query._entities" | "Type", criterion)` is decided by
// the component's Policy against the HOST-verified caller (declare `verify_caller`; the gateway
// forwards the caller's bearer on every fetch). A denied field or object is `null` with an error at
// its path (`UNAUTHENTICATED` / `FORBIDDEN`) and its resolver never runs; a type rule also guards its
// entity resolver; an interface's rules apply to its implementations. A rule naming a type or field
// the SDL does not declare fails every request (a misconfiguration fails closed).
//
// Limits: nesting 64, 10 000 fields per query (fragments counted), no fragment cycles, 1 000
// `_entities` representations; the request is `Content-Type: application/json`. A resolver's
// `HttpError` keeps its message; any other error is `internal error` (logged).

import {
  type DefinitionNode,
  type DirectiveNode,
  type DocumentNode,
  type FieldNode,
  type FragmentDefinitionNode,
  Kind,
  type OperationDefinitionNode,
  parse,
  type SelectionSetNode,
  type TypeNode,
} from "graphql/language";
import { valueFromASTUntyped } from "graphql/utilities";
import type { Ctx } from "./app.js";
import { hostTrigger } from "./caller.js";
import { HttpError } from "./error.js";

/** A field's arguments, as JSON (variables substituted). */
export type Args = Record<string, unknown>;
/** JSON. */
export type Json = unknown;

type RootFn = (ctx: Ctx, args: Args) => Json | Promise<Json>;
type EntityFn = (ctx: Ctx, representation: Record<string, unknown>) => Json | Promise<Json>;
type FieldFn = (ctx: Ctx, parent: Json, args: Args) => Json | Promise<Json>;

const MAX_DEPTH = 64;
const MAX_FIELDS = 10_000;
const MAX_REPRESENTATIONS = 1_000;
const MAX_TEXT_NESTING = 256;
const BUILTIN_SCALARS = new Set(["Int", "Float", "String", "Boolean", "ID"]);

/** A field type: a named type or a list, nullable or not. */
interface Ty {
  nullable: boolean;
  list?: Ty;
  name?: string;
}

function toTy(t: TypeNode, nullable = true): Ty {
  if (t.kind === Kind.NON_NULL_TYPE) return toTy(t.type, false);
  if (t.kind === Kind.LIST_TYPE) return { nullable, list: toTy(t.type) };
  return { nullable, name: t.name.value };
}

function named(t: Ty): string {
  return t.list ? named(t.list) : (t.name as string);
}

type Def =
  | { kind: "object"; fields: Map<string, Ty>; implements: Set<string> }
  | { kind: "interface"; fields: Map<string, Ty>; implements: Set<string> }
  | { kind: "union"; members: Set<string> }
  | { kind: "scalar" | "enum" | "input" };

interface Schema {
  types: Map<string, Def>;
  query: string;
  mutation: string;
}

function parseSchema(sdl: string): Schema {
  const doc = parse(sdl);
  const s: Schema = { types: new Map(), query: "Query", mutation: "Mutation" };
  for (const def of doc.definitions as readonly DefinitionNode[]) {
    switch (def.kind) {
      case Kind.SCHEMA_DEFINITION:
      case Kind.SCHEMA_EXTENSION:
        for (const op of def.operationTypes ?? []) {
          if (op.operation === "query") s.query = op.type.name.value;
          if (op.operation === "mutation") s.mutation = op.type.name.value;
        }
        break;
      case Kind.OBJECT_TYPE_DEFINITION:
      case Kind.OBJECT_TYPE_EXTENSION: {
        const d = s.types.get(def.name.value);
        const o = d?.kind === "object" ? d : { kind: "object" as const, fields: new Map<string, Ty>(), implements: new Set<string>() };
        for (const f of def.fields ?? []) o.fields.set(f.name.value, toTy(f.type));
        for (const i of def.interfaces ?? []) o.implements.add(i.name.value);
        s.types.set(def.name.value, o);
        break;
      }
      case Kind.INTERFACE_TYPE_DEFINITION:
      case Kind.INTERFACE_TYPE_EXTENSION: {
        const d = s.types.get(def.name.value);
        const o =
          d?.kind === "interface"
            ? d
            : { kind: "interface" as const, fields: new Map<string, Ty>(), implements: new Set<string>() };
        for (const i of def.interfaces ?? []) o.implements.add(i.name.value);
        for (const f of def.fields ?? []) o.fields.set(f.name.value, toTy(f.type));
        s.types.set(def.name.value, o);
        break;
      }
      case Kind.UNION_TYPE_DEFINITION:
      case Kind.UNION_TYPE_EXTENSION: {
        const d = s.types.get(def.name.value);
        const u = d?.kind === "union" ? d : { kind: "union" as const, members: new Set<string>() };
        for (const m of def.types ?? []) u.members.add(m.name.value);
        s.types.set(def.name.value, u);
        break;
      }
      case Kind.SCALAR_TYPE_DEFINITION:
        if (!s.types.has(def.name.value)) s.types.set(def.name.value, { kind: "scalar" });
        break;
      case Kind.ENUM_TYPE_DEFINITION:
        if (!s.types.has(def.name.value)) s.types.set(def.name.value, { kind: "enum" });
        break;
      case Kind.INPUT_OBJECT_TYPE_DEFINITION:
        if (!s.types.has(def.name.value)) s.types.set(def.name.value, { kind: "input" });
        break;
      default:
        break;
    }
  }
  return s;
}

function fieldsOf(s: Schema, type: string): Map<string, Ty> | undefined {
  const d = s.types.get(type);
  return d?.kind === "object" || d?.kind === "interface" ? d.fields : undefined;
}

/** Every interface `typeName` implements, transitively (an interface may implement another). */
function interfacesOf(s: Schema, typeName: string): string[] {
  const out: string[] = [];
  const todo = [typeName];
  for (let t = todo.pop(); t !== undefined; t = todo.pop()) {
    const d = s.types.get(t);
    if (d?.kind !== "object" && d?.kind !== "interface") continue;
    for (const i of d.implements) {
      if (i !== typeName && !out.includes(i)) {
        out.push(i);
        todo.push(i);
      }
    }
  }
  return out;
}

function isPossible(s: Schema, declared: string, concrete: string): boolean {
  const d = s.types.get(declared);
  if (d?.kind === "union") return d.members.has(concrete);
  if (d?.kind === "interface") {
    return s.types.get(concrete)?.kind === "object" && interfacesOf(s, concrete).includes(declared);
  }
  return false;
}

/** The open-entity warning was logged (once per module instance: a `Subgraph` is often per request). */
let warnedOpenEntities = false;

/** The deepest bracket nesting of `text` outside strings and comments. */
function textNesting(text: string): number {
  let depth = 0;
  let max = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if (c === "#") {
      while (i < text.length && text[i] !== "\n") i += 1;
    } else if (c === '"') {
      i += 1;
      while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
    } else if (c === "{" || c === "[" || c === "(") {
      depth += 1;
      if (depth > max) max = depth;
    } else if (c === "}" || c === "]" || c === ")") {
      depth = Math.max(0, depth - 1);
    }
  }
  return max;
}

/** A fragment that (transitively) spreads itself, if any. */
function fragmentCycle(doc: DocumentNode): string | undefined {
  const frags = new Map<string, FragmentDefinitionNode>();
  for (const d of doc.definitions) if (d.kind === Kind.FRAGMENT_DEFINITION) frags.set(d.name.value, d);
  const spreads = (set: SelectionSetNode, out: string[]): void => {
    for (const sel of set.selections) {
      if (sel.kind === Kind.FRAGMENT_SPREAD) out.push(sel.name.value);
      else if (sel.selectionSet) spreads(sel.selectionSet, out);
    }
  };
  const state = new Map<string, 1 | 2>();
  const visit = (n: string): boolean => {
    const st = state.get(n);
    if (st === 1) return true;
    if (st === 2) return false;
    state.set(n, 1);
    const def = frags.get(n);
    const out: string[] = [];
    if (def) spreads(def.selectionSet, out);
    for (const m of out) if (visit(m)) return true;
    state.set(n, 2);
    return false;
  };
  for (const n of frags.keys()) if (visit(n)) return n;
  return undefined;
}

/** A federation subgraph: its SDL and resolvers. Build it once, then `serve` each request. */
/** The value of the host's provenance marker on its deploy-time `{ _service { sdl } }` fetch. */
const HOST_INTROSPECTION_TRIGGER = "subgraph-introspection";

export class Subgraph {
  readonly #sdl: string;
  readonly #schema: Schema | Error;
  readonly #roots = new Map<string, RootFn>();
  readonly #entities = new Map<string, EntityFn>();
  readonly #fields = new Map<string, FieldFn>();
  /** `Type.field` field rules, `Type` type rules. */
  readonly #authorize = new Map<string, string>();
  #requireCaller = false;

  /** A subgraph with this SDL (`_service { sdl }` returns it verbatim). */
  constructor(sdl: string) {
    this.#sdl = sdl;
    try {
      this.#schema = parseSchema(sdl);
    } catch (e) {
      this.#schema = e as Error;
    }
  }

  /** Resolve the root `Query.<field>`. */
  query(field: string, fn: RootFn): this {
    this.#roots.set(`query:${field}`, fn);
    return this;
  }

  /** Resolve the root `Mutation.<field>`. */
  mutation(field: string, fn: RootFn): this {
    this.#roots.set(`mutation:${field}`, fn);
    return this;
  }

  /** Resolve an entity of `typeName` from its representation (`{ __typename, <key fields> }`). */
  entity(typeName: string, fn: EntityFn): this {
    this.#entities.set(typeName, fn);
    return this;
  }

  /** Compute `Type.field` from its parent object and arguments. */
  field(typeName: string, field: string, fn: FieldFn): this {
    this.#fields.set(`${typeName}.${field}`, fn);
    return this;
  }

  /**
   * Require a host-verified caller for every field — root fields, `_entities`, `_service` and every
   * nested field. Use it when the subgraph has no anonymous data: its route is also reachable without
   * the gateway. Auto-registration keeps working: the host's own deploy-time `{ _service { sdl } }`
   * fetch carries a host-only provenance marker that `serve` recognises.
   */
  requireCaller(): this {
    this.#requireCaller = true;
    return this;
  }

  /** @internal The entity types anyone can resolve through `_entities` (tests). */
  openEntityTypes(): string[] {
    const schema = this.#schema;
    if (schema instanceof Error || this.#requireCaller) return [];
    const ruled = (k: string) => this.#authorize.has(k);
    if (ruled(schema.query) || ruled(`${schema.query}._entities`)) return [];
    return [...this.#entities.keys()].filter((t) => !ruled(t) && !interfacesOf(schema, t).some(ruled));
  }

  #warnOpenEntities(): void {
    const open = this.openEntityTypes();
    if (open.length > 0 && !warnedOpenEntities) {
      warnedOpenEntities = true;
      try {
        console.warn(
          `boatramp-sdk: subgraph: anyone who can reach this route can resolve ${open.join(", ")} through \`_entities\` (no \`authorize\` on the type, \`Query._entities\` or \`Query\`, and no \`requireCaller\`)`,
        );
      } catch {
        // logging is best-effort
      }
    }
  }

  /** Require `criterion` for a field (`"User.email"`, `"Query._entities"`) or a type (`"User"`). */
  authorize(target: string, criterion: string): this {
    this.#authorize.set(target, criterion);
    return this;
  }

  #misconfigured(schema: Schema): string[] {
    const bad: string[] = [];
    for (const target of this.#authorize.keys()) {
      const dot = target.indexOf(".");
      if (dot < 0) {
        const d = schema.types.get(target);
        if (d?.kind !== "object" && d?.kind !== "interface") {
          bad.push(`authorize("${target}"): the SDL declares no such object type`);
        }
        continue;
      }
      const t = target.slice(0, dot);
      const f = target.slice(dot + 1);
      const ok = f === "_entities" || f === "_service" ? t === schema.query : (fieldsOf(schema, t)?.has(f) ?? false);
      if (!ok) bad.push(`authorize("${target}"): the SDL declares no such field`);
    }
    return bad;
  }

  /**
   * Execute the gateway's request (`POST`, `Content-Type: application/json`, `{query, variables?,
   * operationName?}`). `_service { sdl }` is authorized like any `Query` field (`requireCaller`, the
   * `Query` type rule, a `Query._service` rule) — except for the HOST's deploy-time introspection: a
   * request the host delivered carrying its `x-boatramp-trigger: subgraph-introspection` marker (a
   * host-authority header no client or guest can set) may read `_service`, and only `_service`.
   */
  async serve(ctx: Ctx, req: Request): Promise<Response> {
    const ct = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
    if (ct !== "application/json") {
      return errorResponse(415, "a GraphQL request is `Content-Type: application/json`");
    }
    let body: unknown;
    try {
      body = JSON.parse(await req.text());
    } catch (e) {
      return errorResponse(400, `the body is not JSON: ${(e as Error).message}`);
    }
    const b = (body ?? {}) as { query?: unknown; variables?: unknown; operationName?: unknown };
    if (typeof b.query !== "string") return errorResponse(400, "a GraphQL request has a `query` string");
    const vars = b.variables && typeof b.variables === "object" ? (b.variables as Record<string, unknown>) : {};
    const op = typeof b.operationName === "string" ? b.operationName : undefined;
    const introspection = hostTrigger(req) === HOST_INTROSPECTION_TRIGGER;
    return new Response(JSON.stringify(await this.#run(ctx, b.query, vars, op, introspection)), {
      headers: { "content-type": "application/json" },
    });
  }

  /** Execute `query` and return the GraphQL response object (`{data, errors?}`). */
  async execute(
    ctx: Ctx,
    query: string,
    variables: Record<string, unknown> = {},
    operationName?: string,
  ): Promise<Record<string, unknown>> {
    return this.#run(ctx, query, variables, operationName, false);
  }

  /** `execute`, with whether this is the host's own SDL introspection. */
  async #run(
    ctx: Ctx,
    query: string,
    variables: Record<string, unknown>,
    operationName: string | undefined,
    hostIntrospection: boolean,
  ): Promise<Record<string, unknown>> {
    const only = (message: string) => ({ errors: [{ message }] });
    const schema = this.#schema;
    if (schema instanceof Error) {
      logError(`subgraph SDL does not parse: ${schema.message}`);
      return only("the subgraph's schema does not parse");
    }
    const bad = this.#misconfigured(schema);
    if (bad.length > 0) {
      logError(`subgraph misconfigured: ${bad.join("; ")}`);
      return only("the subgraph is misconfigured");
    }
    this.#warnOpenEntities();
    if (textNesting(query) > MAX_TEXT_NESTING) return only("the query is nested too deeply");
    let doc: DocumentNode;
    try {
      doc = parse(query);
    } catch (e) {
      return only((e as Error).message);
    }
    const cyc = fragmentCycle(doc);
    if (cyc !== undefined) return only(`fragment \`${cyc}\` spreads itself`);
    const ops = doc.definitions.filter((d): d is OperationDefinitionNode => d.kind === Kind.OPERATION_DEFINITION);
    let op: OperationDefinitionNode | undefined;
    if (operationName !== undefined) {
      op = ops.find((o) => o.name?.value === operationName);
      if (!op) return only(`unknown operation \`${operationName}\``);
    } else if (ops.length === 1) {
      op = ops[0];
    } else {
      return only("several operations: name one with `operationName`");
    }
    if (op === undefined) return only("no operation");
    if (op.operation === "subscription") return only("subscriptions are not served by a subgraph");
    const kind = op.operation;
    const rootType = kind === "query" ? schema.query : schema.mutation;
    const x = new Exec(
      {
        sdl: this.#sdl,
        roots: this.#roots,
        entities: this.#entities,
        fields: this.#fields,
        authorize: this.#authorize,
        requireCaller: this.#requireCaller,
        hostIntrospection,
      },
      schema,
      ctx,
      doc,
      variables,
    );
    const data = await x.root(rootType, kind, op.selectionSet);
    if (x.tooLarge) return only(`the query expands to more than ${MAX_FIELDS} fields`);
    return x.errors.length > 0 ? { data, errors: x.errors } : { data };
  }
}

function errorResponse(status: number, message: string): Response {
  return new Response(JSON.stringify({ errors: [{ message }] }), { status, headers: { "content-type": "application/json" } });
}

function logError(message: string): void {
  try {
    console.error(`boatramp-sdk: ${message}`);
  } catch {
    // logging is best-effort
  }
}

/** A non-null field resolved to `null`: propagates to the nearest nullable parent. */
const BUBBLE = Symbol("bubble");

type Path = (string | number)[];

interface Parts {
  sdl: string;
  roots: ReadonlyMap<string, RootFn>;
  entities: ReadonlyMap<string, EntityFn>;
  fields: ReadonlyMap<string, FieldFn>;
  authorize: ReadonlyMap<string, string>;
  requireCaller: boolean;
  /** The host's deploy-time `{ _service { sdl } }` fetch (see `Subgraph.serve`). */
  hostIntrospection: boolean;
}

class Exec {
  readonly errors: Record<string, unknown>[] = [];
  fieldsSeen = 0;
  tooLarge = false;
  /** The document's fragments, indexed once. */
  readonly #fragments = new Map<string, FragmentDefinitionNode>();

  constructor(
    private readonly sg: Parts,
    private readonly schema: Schema,
    private readonly ctx: Ctx,
    doc: DocumentNode,
    private readonly variables: Record<string, unknown>,
  ) {
    for (const d of doc.definitions) if (d.kind === Kind.FRAGMENT_DEFINITION) this.#fragments.set(d.name.value, d);
  }

  error(message: string, path: Path, code?: string): void {
    this.errors.push(code ? { message, path: [...path], extensions: { code } } : { message, path: [...path] });
  }

  resolverError(e: unknown, path: Path): void {
    if (e instanceof HttpError) {
      this.error(e.message, path);
      return;
    }
    logError(`subgraph resolver failed: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}`);
    this.error("internal error", path);
  }

  args(field: FieldNode): Args {
    const out: Args = {};
    for (const a of field.arguments ?? []) out[a.name.value] = valueFromASTUntyped(a.value, this.variables) ?? null;
    return out;
  }

  skipped(directives: readonly DirectiveNode[] | undefined): boolean {
    for (const d of directives ?? []) {
      const name = d.name.value;
      if (name !== "skip" && name !== "include") continue;
      const arg = d.arguments?.find((a) => a.name.value === "if");
      const cond = arg ? valueFromASTUntyped(arg.value, this.variables) === true : false;
      if ((name === "skip" && cond) || (name === "include" && !cond)) return true;
    }
    return false;
  }

  #code(): string {
    return this.ctx.caller === undefined ? "UNAUTHENTICATED" : "FORBIDDEN";
  }

  /**
   * THE authorization check — every resolution path calls it: `requireCaller`, the type rule of
   * `typeName` and of its interfaces, and — for a field — the field rule on the type and its
   * interfaces. A string denies (the error code).
   */
  check(typeName: string, field?: string): string | undefined {
    if (this.sg.requireCaller && this.ctx.caller === undefined) return this.#code();
    const d = this.schema.types.get(typeName);
    const owners = [typeName, ...interfacesOf(this.schema, typeName)];
    for (const owner of owners) {
      const keys = field === undefined ? [owner] : [owner, `${owner}.${field}`];
      for (const k of keys) {
        const c = this.sg.authorize.get(k);
        if (c !== undefined && !this.ctx.can(c)) return this.#code();
      }
    }
    return undefined;
  }

  /** `_service`: the host's own introspection reads it; anyone else passes the `Query` field rules. */
  checkService(rootType: string): string | undefined {
    return this.sg.hostIntrospection ? undefined : this.check(rootType, "_service");
  }

  /** Whether a fragment on `condition` applies to an object of `typeName`. */
  applies(condition: string, typeName: string): boolean {
    return condition === typeName || isPossible(this.schema, condition, typeName);
  }

  /** Why `field`'s selection does not fit its declared type (checked before anything resolves). */
  shapeError(ty: Ty, field: FieldNode): string | undefined {
    const name = named(ty);
    const selected = (field.selectionSet?.selections.length ?? 0) > 0;
    const d = this.schema.types.get(name);
    const leaf = BUILTIN_SCALARS.has(name) || d?.kind === "scalar" || d?.kind === "enum";
    const composite = d?.kind === "object" || d?.kind === "interface" || d?.kind === "union";
    if (leaf && selected) return `field "${field.name.value}" of type \`${name}\` has no subfields`;
    if (composite && !selected) return `field "${field.name.value}" of type \`${name}\` must have a selection of subfields`;
    if (!leaf && !composite) return `the subgraph's schema does not declare the output type \`${name}\``;
    return undefined;
  }

  collect(typeName: string, set: SelectionSetNode, out: FieldNode[], depth = 0): void {
    if (depth > MAX_DEPTH || this.tooLarge) return;
    for (const sel of set.selections) {
      if (this.skipped(sel.directives)) continue;
      if (sel.kind === Kind.FIELD) {
        this.fieldsSeen += 1;
        if (this.fieldsSeen > MAX_FIELDS) {
          this.tooLarge = true;
          return;
        }
        out.push(sel);
      } else if (sel.kind === Kind.INLINE_FRAGMENT) {
        if (!sel.typeCondition || this.applies(sel.typeCondition.name.value, typeName)) {
          this.collect(typeName, sel.selectionSet, out, depth + 1);
        }
      } else {
        const def = this.#fragments.get(sel.name.value);
        if (def && this.applies(def.typeCondition.name.value, typeName)) this.collect(typeName, def.selectionSet, out, depth + 1);
      }
    }
  }

  async root(rootType: string, kind: "query" | "mutation", set: SelectionSetNode): Promise<Record<string, unknown> | null> {
    const fields: FieldNode[] = [];
    this.collect(rootType, set, fields);
    const data: Record<string, unknown> = {};
    for (const field of fields) {
      if (this.tooLarge) return null;
      const key = field.alias?.value ?? field.name.value;
      const name = field.name.value;
      const path: Path = [key];
      let v: unknown;
      if (name === "__typename") v = rootType;
      else if ((name === "_service" || name === "_entities") && kind === "query") {
        const code = name === "_service" ? this.checkService(rootType) : this.check(rootType, name);
        if (code) {
          this.error("not authorized", path, code);
          v = null;
        } else if (name === "_service") v = this.service(field, path);
        else v = await this.entities(field, path);
      } else v = await this.rootField(rootType, kind, field, path);
      if (v === BUBBLE) return null;
      data[key] = v;
    }
    return data;
  }

  service(field: FieldNode, path: Path): unknown {
    const fields: FieldNode[] = [];
    if (field.selectionSet) this.collect("_Service", field.selectionSet, fields);
    const out: Record<string, unknown> = {};
    for (const f of fields) {
      const key = f.alias?.value ?? f.name.value;
      if (f.name.value === "sdl") out[key] = this.sg.sdl;
      else if (f.name.value === "__typename") out[key] = "_Service";
      else {
        this.error(`Cannot query field "${f.name.value}" on type "_Service"`, [...path, key]);
        out[key] = null;
      }
    }
    return out;
  }

  async rootField(rootType: string, kind: string, field: FieldNode, path: Path): Promise<unknown> {
    const name = field.name.value;
    const ty = fieldsOf(this.schema, rootType)?.get(name);
    if (!ty) {
      this.error(`Cannot query field "${name}" on type "${rootType}"`, path);
      return null;
    }
    const shape = this.shapeError(ty, field);
    if (shape) {
      this.error(shape, path);
      return this.complete(null, ty, field, path, true);
    }
    const code = this.check(rootType, name);
    if (code) {
      this.error("not authorized", path, code);
      return this.complete(null, ty, field, path, true);
    }
    const fn = this.sg.roots.get(`${kind}:${name}`);
    let v: unknown;
    try {
      if (!fn) throw new HttpError(400, `no resolver for ${rootType}.${name}`);
      v = await fn(this.ctx, this.args(field));
    } catch (e) {
      this.resolverError(e, path);
      return this.complete(null, ty, field, path, true);
    }
    return this.complete(v, ty, field, path, false);
  }

  async entities(field: FieldNode, path: Path): Promise<unknown> {
    const reprs = this.args(field).representations;
    const list = Array.isArray(reprs) ? reprs : [];
    if (list.length > MAX_REPRESENTATIONS) {
      this.error(`at most ${MAX_REPRESENTATIONS} representations per \`_entities\` fetch`, path);
      return null;
    }
    const out: unknown[] = [];
    for (let i = 0; i < list.length; i += 1) {
      const repr = list[i] as Record<string, unknown> | null;
      const p = [...path, i];
      const typeName = repr?.__typename;
      if (typeof typeName !== "string") {
        this.error("a representation has no `__typename`", p);
        out.push(null);
        continue;
      }
      if (this.schema.types.get(typeName)?.kind !== "object") {
        this.error(`\`${typeName}\` is not an object type of this subgraph`, p);
        out.push(null);
        continue;
      }
      const code = this.check(typeName);
      if (code) {
        this.error("not authorized", p, code);
        out.push(null);
        continue;
      }
      const fn = this.sg.entities.get(typeName);
      let v: unknown;
      try {
        if (!fn) throw new HttpError(400, `no entity resolver for ${typeName}`);
        v = await fn(this.ctx, repr as Record<string, unknown>);
      } catch (e) {
        this.resolverError(e, p);
        out.push(null);
        continue;
      }
      if (v === null || v === undefined) {
        out.push(null);
        continue;
      }
      const r = await this.object(typeName, v, field.selectionSet as SelectionSetNode, p);
      out.push(r === BUBBLE ? null : r);
    }
    return out;
  }

  async complete(value: unknown, ty: Ty, field: FieldNode, path: Path, errored: boolean): Promise<unknown> {
    const fail = (message: string): unknown => {
      this.error(message, path);
      return ty.nullable ? null : BUBBLE;
    };
    if (value === null || value === undefined) {
      if (!ty.nullable) {
        if (!errored) this.error(`non-null field \`${field.name.value}\` resolved to null`, path);
        return BUBBLE;
      }
      return null;
    }
    if (ty.list) {
      if (!Array.isArray(value)) return fail("expected a list");
      const out: unknown[] = [];
      for (let i = 0; i < value.length; i += 1) {
        const v = await this.complete(value[i], ty.list, field, [...path, i], false);
        if (v === BUBBLE) return ty.nullable ? null : BUBBLE;
        out.push(v);
      }
      return out;
    }
    const name = ty.name as string;
    const selected = (field.selectionSet?.selections.length ?? 0) > 0;
    const d = this.schema.types.get(name);
    if (BUILTIN_SCALARS.has(name)) {
      if (selected) return fail(`field of scalar type \`${name}\` has no subfields`);
      if (typeof value === "object") return fail(`expected a \`${name}\``);
      return value;
    }
    if (d?.kind === "scalar") {
      if (selected) return fail(`field of scalar type \`${name}\` has no subfields`);
      return value;
    }
    if (d?.kind === "enum") {
      if (selected || typeof value !== "string") return fail(`expected a \`${name}\` value`);
      return value;
    }
    if (d?.kind === "object" || d?.kind === "interface" || d?.kind === "union") {
      if (!selected) return fail(`field of type \`${name}\` must have a selection of subfields`);
      if (typeof value !== "object" || Array.isArray(value)) return fail(`expected a \`${name}\` object`);
      let concrete = name;
      if (d.kind !== "object") {
        const tn = (value as Record<string, unknown>).__typename;
        if (typeof tn !== "string" || !isPossible(this.schema, name, tn)) {
          return fail(`a \`${name}\` value must name one of its possible types in \`__typename\``);
        }
        concrete = tn;
      }
      const v = await this.object(concrete, value, field.selectionSet as SelectionSetNode, path);
      if (v === BUBBLE) return ty.nullable ? null : BUBBLE;
      return v;
    }
    return fail(`the subgraph's schema does not declare the output type \`${name}\``);
  }

  async object(typeName: string, value: unknown, set: SelectionSetNode, path: Path): Promise<unknown> {
    if (path.length > MAX_DEPTH * 2) {
      this.error("the query is nested too deeply", path);
      return BUBBLE;
    }
    const code = this.check(typeName);
    if (code) {
      this.error("not authorized", path, code);
      return BUBBLE;
    }
    const fields: FieldNode[] = [];
    this.collect(typeName, set, fields);
    const out: Record<string, unknown> = {};
    const parent = (value ?? {}) as Record<string, unknown>;
    for (const field of fields) {
      if (this.tooLarge) return BUBBLE;
      const key = field.alias?.value ?? field.name.value;
      const name = field.name.value;
      const p = [...path, key];
      if (name === "__typename") {
        out[key] = typeName;
        continue;
      }
      const ty = fieldsOf(this.schema, typeName)?.get(name);
      if (!ty) {
        this.error(`Cannot query field "${name}" on type "${typeName}"`, p);
        out[key] = null;
        continue;
      }
      let v: unknown;
      const shape = this.shapeError(ty, field);
      const denied = shape ? undefined : this.check(typeName, name);
      if (shape) {
        this.error(shape, p);
        v = await this.complete(null, ty, field, p, true);
      } else if (denied) {
        this.error("not authorized", p, denied);
        v = await this.complete(null, ty, field, p, true);
      } else {
        const fn = this.sg.fields.get(`${typeName}.${name}`);
        let resolved: unknown;
        let failed = false;
        try {
          resolved = fn ? await fn(this.ctx, value, this.args(field)) : parent[name];
        } catch (e) {
          this.resolverError(e, p);
          failed = true;
        }
        v = await this.complete(failed ? null : resolved, ty, field, p, failed);
      }
      if (v === BUBBLE) return BUBBLE;
      out[key] = v;
    }
    return out;
  }
}
