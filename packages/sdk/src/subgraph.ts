// `@boatramp/sdk/subgraph` — serve a GraphQL federation SUBGRAPH from a handler (parity with the
// Rust SDK's `subgraph` module: the same API, the same execution rules).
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
//   handler({ route: "POST /", subgraph: true }, (ctx, req) => sg.serve(ctx, req));
//
// Resolvers return plain JSON; nested fields are read from it (or computed by a `field` resolver).
// Aliases, fragments, `@skip` / `@include`, variables and GraphQL null propagation are applied.
// Field-level `authorize` is decided by the component's Policy against the HOST-verified caller
// (declare `verify_caller`; the gateway forwards the caller's bearer on every fetch): a denied field
// is `null` with an error at its path (`UNAUTHENTICATED` / `FORBIDDEN`) and its resolver never runs.
// A resolver's `HttpError` keeps its message; any other error is `internal error` (logged).

import {
  type DefinitionNode,
  type DirectiveNode,
  type DocumentNode,
  type FieldNode,
  Kind,
  type OperationDefinitionNode,
  parse,
  type SelectionSetNode,
  type TypeNode,
} from "graphql/language";
import { valueFromASTUntyped } from "graphql/utilities";
import type { Ctx } from "./app.js";
import { HttpError } from "./error.js";

/** A field's arguments, as JSON (variables substituted). */
export type Args = Record<string, unknown>;
/** JSON. */
export type Json = unknown;

type RootFn = (ctx: Ctx, args: Args) => Json | Promise<Json>;
type EntityFn = (ctx: Ctx, representation: Record<string, unknown>) => Json | Promise<Json>;
type FieldFn = (ctx: Ctx, parent: Json, args: Args) => Json | Promise<Json>;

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

interface Schema {
  objects: Map<string, Map<string, Ty>>;
  query: string;
  mutation: string;
}

function parseSchema(sdl: string): Schema {
  const doc = parse(sdl);
  const s: Schema = { objects: new Map(), query: "Query", mutation: "Mutation" };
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
      case Kind.OBJECT_TYPE_EXTENSION:
      case Kind.INTERFACE_TYPE_DEFINITION:
      case Kind.INTERFACE_TYPE_EXTENSION: {
        const fields = s.objects.get(def.name.value) ?? new Map<string, Ty>();
        for (const f of def.fields ?? []) fields.set(f.name.value, toTy(f.type));
        s.objects.set(def.name.value, fields);
        break;
      }
      default:
        break;
    }
  }
  return s;
}

/** How deeply a query may nest (selections and fragments). */
const MAX_DEPTH = 64;

/** A federation subgraph: its SDL and resolvers. Build it once, then `serve` each request. */
export class Subgraph {
  readonly #sdl: string;
  readonly #schema: Schema | Error;
  readonly #roots = new Map<string, RootFn>();
  readonly #entities = new Map<string, EntityFn>();
  readonly #fields = new Map<string, FieldFn>();
  readonly #authorize = new Map<string, string>();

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

  /** Require `criterion` for `typeField` (`"User.email"`), decided by the component's policy. */
  authorize(typeField: string, criterion: string): this {
    this.#authorize.set(typeField, criterion);
    return this;
  }

  /** Execute the gateway's request (`POST` JSON `{query, variables?, operationName?}`). */
  async serve(ctx: Ctx, req: Request): Promise<Response> {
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
    return new Response(JSON.stringify(await this.execute(ctx, b.query, vars, op)), {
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
    const schema = this.#schema;
    if (schema instanceof Error) {
      logError(`subgraph SDL does not parse: ${schema.message}`);
      return { errors: [{ message: "the subgraph's schema does not parse" }] };
    }
    let doc: DocumentNode;
    try {
      doc = parse(query);
    } catch (e) {
      return { errors: [{ message: (e as Error).message }] };
    }
    const ops = doc.definitions.filter((d): d is OperationDefinitionNode => d.kind === Kind.OPERATION_DEFINITION);
    let op: OperationDefinitionNode | undefined;
    if (operationName !== undefined) {
      op = ops.find((o) => o.name?.value === operationName);
      if (!op) return { errors: [{ message: `unknown operation \`${operationName}\`` }] };
    } else if (ops.length === 1) {
      op = ops[0];
    } else {
      return { errors: [{ message: "several operations: name one with `operationName`" }] };
    }
    if (op === undefined) return { errors: [{ message: "no operation" }] };
    if (op.operation === "subscription") return { errors: [{ message: "subscriptions are not served by a subgraph" }] };
    const kind = op.operation;
    const rootType = kind === "query" ? schema.query : schema.mutation;
    const x = new Exec(this, schema, ctx, doc, variables);
    const data = await x.root(rootType, kind, op.selectionSet);
    return x.errors.length > 0 ? { data, errors: x.errors } : { data };
  }

  /** @internal */
  get internals() {
    return { sdl: this.#sdl, roots: this.#roots, entities: this.#entities, fields: this.#fields, authorize: this.#authorize };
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
class Bubble {}
const BUBBLE = new Bubble();

type Path = (string | number)[];

class Exec {
  readonly errors: Record<string, unknown>[] = [];
  readonly #sg: ReturnType<() => Subgraph["internals"]>;

  constructor(
    sg: Subgraph,
    private readonly schema: Schema,
    private readonly ctx: Ctx,
    private readonly doc: DocumentNode,
    private readonly variables: Record<string, unknown>,
  ) {
    this.#sg = sg.internals;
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

  allowed(typeName: string, field: string): string | undefined {
    const c = this.#sg.authorize.get(`${typeName}.${field}`);
    if (c === undefined || this.ctx.can(c)) return undefined;
    return this.ctx.caller === undefined ? "UNAUTHENTICATED" : "FORBIDDEN";
  }

  collect(typeName: string, set: SelectionSetNode, out: FieldNode[], depth = 0): void {
    if (depth > MAX_DEPTH) return;
    for (const sel of set.selections) {
      if (this.skipped(sel.directives)) continue;
      if (sel.kind === Kind.FIELD) {
        out.push(sel);
      } else if (sel.kind === Kind.INLINE_FRAGMENT) {
        if (!sel.typeCondition || sel.typeCondition.name.value === typeName) {
          this.collect(typeName, sel.selectionSet, out, depth + 1);
        }
      } else {
        const def = this.doc.definitions.find(
          (d) => d.kind === Kind.FRAGMENT_DEFINITION && d.name.value === sel.name.value,
        );
        if (def && def.kind === Kind.FRAGMENT_DEFINITION && def.typeCondition.name.value === typeName) {
          this.collect(typeName, def.selectionSet, out, depth + 1);
        }
      }
    }
  }

  async root(rootType: string, kind: "query" | "mutation", set: SelectionSetNode): Promise<Record<string, unknown> | null> {
    const fields: FieldNode[] = [];
    this.collect(rootType, set, fields);
    const data: Record<string, unknown> = {};
    for (const field of fields) {
      const key = field.alias?.value ?? field.name.value;
      const name = field.name.value;
      const path: Path = [key];
      let v: unknown;
      if (name === "__typename") v = rootType;
      else if (name === "_service" && kind === "query") {
        v = await this.object("_Service", { sdl: this.#sg.sdl }, field.selectionSet as SelectionSetNode, path);
      } else if (name === "_entities" && kind === "query") v = await this.entities(field, path);
      else v = await this.rootField(rootType, kind, field, path);
      if (v === BUBBLE) return null;
      data[key] = v;
    }
    return data;
  }

  async rootField(rootType: string, kind: string, field: FieldNode, path: Path): Promise<unknown> {
    const name = field.name.value;
    const ty = this.schema.objects.get(rootType)?.get(name);
    if (!ty) {
      this.error(`Cannot query field "${name}" on type "${rootType}"`, path);
      return null;
    }
    const denied = this.allowed(rootType, name);
    if (denied) {
      this.error("not authorized", path, denied);
      return await this.complete(null, ty, field, path, true);
    }
    const fn = this.#sg.roots.get(`${kind}:${name}`);
    let v: unknown;
    try {
      if (!fn) throw new HttpError(400, `no resolver for ${rootType}.${name}`);
      v = await fn(this.ctx, this.args(field));
    } catch (e) {
      this.resolverError(e, path);
      return await this.complete(null, ty, field, path, true);
    }
    return await this.complete(v, ty, field, path, false);
  }

  async entities(field: FieldNode, path: Path): Promise<unknown> {
    const reprs = this.args(field).representations;
    const out: unknown[] = [];
    const list = Array.isArray(reprs) ? reprs : [];
    for (let i = 0; i < list.length; i += 1) {
      const repr = list[i];
      const p = [...path, i];
      const typeName = (repr as Record<string, unknown> | null)?.__typename;
      if (typeof typeName !== "string") {
        this.error("a representation has no `__typename`", p);
        out.push(null);
        continue;
      }
      const fn = this.#sg.entities.get(typeName);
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
      const obj = typeof v === "object" ? { __typename: typeName, ...(v as object) } : v;
      const r = await this.object(typeName, obj, field.selectionSet as SelectionSetNode, p);
      out.push(r === BUBBLE ? null : r);
    }
    return out;
  }

  async complete(value: unknown, ty: Ty, field: FieldNode, path: Path, errored: boolean): Promise<unknown> {
    if (value === null || value === undefined) {
      if (!ty.nullable) {
        if (!errored) this.error(`non-null field \`${field.name.value}\` resolved to null`, path);
        return BUBBLE;
      }
      return null;
    }
    if (ty.list) {
      if (!Array.isArray(value)) {
        this.error("expected a list", path);
        return ty.nullable ? null : BUBBLE;
      }
      const out: unknown[] = [];
      for (let i = 0; i < value.length; i += 1) {
        const v = await this.complete(value[i], ty.list, field, [...path, i], false);
        if (v === BUBBLE) return ty.nullable ? null : BUBBLE;
        out.push(v);
      }
      return out;
    }
    if (!field.selectionSet || field.selectionSet.selections.length === 0) return value;
    const tn = (value as Record<string, unknown>).__typename;
    const concrete = typeof tn === "string" ? tn : (ty.name as string);
    const v = await this.object(concrete, value, field.selectionSet, path);
    if (v === BUBBLE) return ty.nullable ? null : BUBBLE;
    return v;
  }

  async object(typeName: string, value: unknown, set: SelectionSetNode, path: Path): Promise<unknown> {
    if (path.length > MAX_DEPTH * 2) {
      this.error("the query is nested too deeply", path);
      return BUBBLE;
    }
    const fields: FieldNode[] = [];
    this.collect(typeName, set, fields);
    const out: Record<string, unknown> = {};
    const parent = (value ?? {}) as Record<string, unknown>;
    for (const field of fields) {
      const key = field.alias?.value ?? field.name.value;
      const name = field.name.value;
      const p = [...path, key];
      if (name === "__typename") {
        out[key] = typeName;
        continue;
      }
      let ty = this.schema.objects.get(typeName)?.get(name);
      if (!ty && typeName === "_Service" && name === "sdl") ty = { nullable: false, name: "String" };
      if (!ty) {
        this.error(`Cannot query field "${name}" on type "${typeName}"`, p);
        out[key] = null;
        continue;
      }
      let v: unknown;
      const denied = this.allowed(typeName, name);
      if (denied) {
        this.error("not authorized", p, denied);
        v = await this.complete(null, ty, field, p, true);
      } else {
        const fn = this.#sg.fields.get(`${typeName}.${name}`);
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
