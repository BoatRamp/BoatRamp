// Single-instance entry kinds (`session(...)`, `tcpConnection(...)`): a component declares at most
// one handler of each. Shared registration + dispatch, parity with the Rust SDK's `#[session]` /
// `#[tcp_connection]` (one registered handler; none or two is an error).

const PROBE = Symbol.for("boatramp.sdk.probe");

/** One registered single-instance handler (`session(...)` / `tcpConnection(...)`). */
export interface EntryDef<F> {
  readonly kind: string;
  readonly name: string | undefined;
  /** @internal Where it was registered (build-time probe only). */
  readonly site: string | undefined;
  /** @internal */
  readonly fn: F;
}

/** A registry for one single-instance entry kind (used by the SDK). */
export class EntryRegistry<F extends (...args: never[]) => unknown> {
  readonly #defs: EntryDef<F>[] = [];
  #sealed = false;
  readonly kind: string;

  constructor(kind: string) {
    this.kind = kind;
  }

  register(fn: F, name: string | undefined, caller: Function): EntryDef<F> {
    if (typeof fn !== "function") throw new Error(`${this.kind}(fn): fn is the handler body`);
    if (isAsyncFunction(fn)) {
      throw new Error(
        `${this.kind}(...): the handler is synchronous — an async function would be acknowledged before its work settles; use the synchronous host APIs`,
      );
    }
    if (this.#sealed) {
      throw new Error(`${this.kind}(...) after the component started serving: declare it at module top level`);
    }
    let site: string | undefined;
    if ((globalThis as Record<symbol, unknown>)[PROBE]) {
      const holder: { stack?: string } = {};
      (Error as unknown as { captureStackTrace?: (o: object, f: Function) => void }).captureStackTrace?.(holder, caller);
      site = (holder.stack ?? "").split("\n")[1]?.trim();
    }
    const def: EntryDef<F> = Object.freeze({ kind: this.kind, name, site, fn });
    this.#defs.push(def);
    return def;
  }

  registered(): readonly EntryDef<F>[] {
    return Object.freeze([...this.#defs]);
  }

  /** The one registered handler (sealing the registry); throws on none or several. */
  one(): F {
    this.#sealed = true;
    if (this.#defs.length === 0) throw new Error(`no ${this.kind}(...) handler is registered`);
    if (this.#defs.length > 1) {
      throw new Error(`more than one ${this.kind}(...) handler: a component has exactly one`);
    }
    return (this.#defs[0] as EntryDef<F>).fn;
  }

  reset(): void {
    this.#defs.length = 0;
    this.#sealed = false;
  }
}

/** @internal The value a returned Promise would carry — refused (the host acks on return). */
/** @internal Whether `fn` is an `async function` or an `async function*` (refused: the host acks on return). */
export function isAsyncFunction(fn: unknown): boolean {
  const name = (fn as { constructor?: { name?: string } } | undefined)?.constructor?.name;
  return name === "AsyncFunction" || name === "AsyncGeneratorFunction";
}

export function refusePromise(kind: string, r: unknown): void {
  if (
    (typeof r === "object" || typeof r === "function") &&
    r !== null &&
    (typeof (r as { then?: unknown }).then === "function" || Symbol.asyncIterator in r)
  ) {
    throw new Error(`a ${kind} is synchronous: it returned a Promise or an async iterator (the host proceeds when the call returns)`);
  }
}

/** @internal A thrown value carrying the host error variant `payload` (the component-binding convention). */
export function withPayload(message: string, payload: unknown): Error {
  return Object.assign(new Error(message), { payload });
}
