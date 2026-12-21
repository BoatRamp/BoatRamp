// `@boatramp/sdk/graphql` — run an operation against the project's composed federation supergraph
// in-process (`boatramp:handlers/graphql`): the same planner and executor an external `/graphql`
// request uses, without a network hop. Deny-by-default: only operations on the project's
// registered safelist run, and the caller's own `Authorization` (forwarded with `authorization`)
// is re-verified by every subgraph — a guest cannot escalate by running a query.
//
//   import * as graphql from "@boatramp/sdk/graphql";
//   const me = graphql.run("{ me { name } }", { authorization: req.headers.get("authorization") }).data();

import { run as hostRun, runPersisted as hostRunPersisted } from "boatramp:handlers/graphql";
import { CapabilityError, rethrowHost } from "./error.js";

/**
 * Why a supergraph run was refused — the host's `graphql-error`, every case kept: `access-denied`,
 * `not-safelisted`, `plan-failed`, `depth-exceeded` (shared with `invoke`), `failed`.
 */
export type GraphqlErrorKind = "access-denied" | "not-safelisted" | "plan-failed" | "depth-exceeded" | "failed";

/** A refused run (or a response that carries GraphQL `errors`, for `data()`). */
export class GraphqlError extends CapabilityError<GraphqlErrorKind> {
  constructor(kind: GraphqlErrorKind, detail = "", context?: string) {
    super("graphql", kind, detail, context);
    this.name = "GraphqlError";
  }
}

/** Run options. */
export interface RunOptions {
  /** The variables (a JSON object). */
  variables?: Record<string, unknown>;
  /** Selects one of several operations in the document. */
  operationName?: string;
  /** The caller's raw `Authorization` header value (scheme included), forwarded to every subgraph. */
  authorization?: string | null;
}

/** The supergraph's `{data, errors}` response (as an external `/graphql` POST returns it). */
export class GraphqlResponse {
  /** The raw JSON bytes. */
  readonly body: Uint8Array;

  constructor(body: Uint8Array) {
    this.body = body;
  }

  /** The whole response parsed. */
  json<T = unknown>(): T {
    return JSON.parse(new TextDecoder().decode(this.body)) as T;
  }

  /** The `errors[].message` strings (empty when there is none). */
  errors(): string[] {
    const v = this.json<{ errors?: unknown }>();
    return Array.isArray(v.errors)
      ? v.errors.map((e) =>
          e && typeof e === "object" && typeof (e as { message?: unknown }).message === "string"
            ? (e as { message: string }).message
            : JSON.stringify(e),
        )
      : [];
  }

  /** The `data` member — a `GraphqlError` (`failed`) when the response carries `errors`. */
  data<T = unknown>(): T {
    const errors = this.errors();
    if (errors.length > 0) throw new GraphqlError("failed", errors.join("; "));
    return (this.json<{ data?: unknown }>().data ?? null) as T;
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new GraphqlError(kind as GraphqlErrorKind, detail, context));
}

/** Run the GraphQL document `query`. */
export function run(query: string, opts: RunOptions = {}): GraphqlResponse {
  try {
    return new GraphqlResponse(
      hostRun({
        query,
        variables: JSON.stringify(opts.variables ?? {}),
        operationName: opts.operationName,
        authorization: opts.authorization ?? undefined,
      }),
    );
  } catch (e) {
    fail(e, "run");
  }
}

/** Run the persisted operation whose safelist hash (sha256-hex of the query text) is `hash`. */
export function runPersisted(hash: string, opts: Omit<RunOptions, "operationName"> = {}): GraphqlResponse {
  try {
    return new GraphqlResponse(
      hostRunPersisted(hash, JSON.stringify(opts.variables ?? {}), opts.authorization ?? undefined),
    );
  } catch (e) {
    fail(e, "run-persisted");
  }
}
