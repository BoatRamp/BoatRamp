// The `blob` module's error type and the shared page shape — a module of its own, so the
// separately-gated `listPage` (`blob/list.ts`) does not pull the `wasi:blobstore` imports of
// `blob.ts` into a component that only pages.

import { CapabilityError, rethrowHost } from "../error.js";

/** `wasi:blobstore` reports every failure as one message: the kind is always `failed`. */
export type BlobErrorKind = "failed";

/** A failed `blob` call (`detail` is the host's message). */
export class BlobError extends CapabilityError<BlobErrorKind> {
  constructor(detail: string, context?: string) {
    super("blob", "failed", detail, context);
    this.name = "BlobError";
  }
}

/** @internal */
export function fail(e: unknown, context: string): never {
  rethrowHost(e, (_kind, detail) => new BlobError(detail, context));
}

/** One bounded page of a listing (`listPage`). */
export interface Page {
  /** Container-relative object names (nested keys included). */
  names: string[];
  /** An OPAQUE cursor to resume after; `undefined` once the listing is exhausted. */
  cursor: string | undefined;
}

