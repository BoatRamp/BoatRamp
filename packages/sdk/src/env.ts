// `@boatramp/sdk/env` — the handler's environment (`wasi:cli/environment`): the operator's
// per-handler `env` plus bound secrets. Read once per invocation and cached for it.

import { getEnvironment } from "wasi:cli/environment@0.2.10";
import { HttpError } from "./error.js";

let cache: Map<string, string> | undefined;

function vars(): Map<string, string> {
  cache ??= new Map(getEnvironment());
  return cache;
}

/** The variable `name`, if set. */
export function get(name: string): string | undefined {
  return vars().get(name);
}

/** The variable `name`; unset is a `500` (`HttpError`) naming it — a deployment mistake. */
export function require(name: string): string {
  const v = get(name);
  if (v === undefined) throw new HttpError(500, `environment variable ${name} is not set`);
  return v;
}

/** Every variable, as an object. */
export function all(): Record<string, string> {
  return Object.fromEntries(vars());
}

/** @internal Drop the cache (tests). */
export function resetEnvCache(): void {
  cache = undefined;
}
