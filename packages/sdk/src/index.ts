// @boatramp/sdk — the boatramp handler-authoring SDK for JavaScript/TypeScript.
//
// Status: P0 (scaffolding). This release carries the typed function-manifest format; the handler
// API (`handler`/`app`), `Request`/`Response`, and the capability modules (`@boatramp/sdk/orm`,
// `/sql`, ...) arrive from P1 on. The package also ships the exact host WIT of its boatramp
// release under `wit/` and generated low-level typings for the `boatramp:handlers/*` module
// specifiers under `types/`.
export * as manifest from "./manifest.js";
export { SECTION, toLine, payload } from "./manifest.js";
export type { ManifestLine, Trigger } from "./manifest.js";
