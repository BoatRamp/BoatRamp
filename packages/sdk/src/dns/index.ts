// `@boatramp/sdk/dns` — host-side lookups (`resolveMx` / `resolveAddr` / `resolveTxt`,
// `dns-resolve`) and record writes (`dns.publish`, `dns-publish`). Re-export-only, so a component
// that only resolves does not import (or require) `dns-publish`, and vice versa.

export { type Mx, ResolveError, type ResolveErrorKind, resolveAddr, resolveMx, resolveTxt } from "./resolve.js";
export * as publish from "./publish.js";
