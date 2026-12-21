// `@boatramp/sdk/target-context` — the app context a verified capability TARGET carried
// (`boatramp:handlers/target-context`): read back what the minter attached (e.g. a per-client
// `sub`) to apply your own within-tenant filter. The host-forced target tenant is never exposed.

import { get as hostGet } from "boatramp:handlers/target-context";

/** The app context of the current request's capability target (empty when there is none). */
export function get(): Map<string, string> {
  return new Map(hostGet());
}
