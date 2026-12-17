// Usage markers: the value-level half of the `requires` derivation (ratified D3, plan §3.3).
//
// Some host features are needed by a VALUE a handler sends, never by an import: an `orm` subquery
// node (`orm-subquery`), `is-own` (`orm-own-pref`), `count(DISTINCT …)` (`count-distinct`), a
// pgvector node (`orm-vector`), a bound JSON document (`sql-json`), a streaming route
// (`streaming`). Each SDK function that emits such a value calls `mark(<MARKER>)` with the marker
// string `"\0BRREQ:<token>\0"` — the same bytes as the Rust SDK's `requires::marker_string`.
//
// The package is `"sideEffects": false` and these are standalone functions, so esbuild drops an
// unused function together with its marker string: the bundle `boatramp function build` scans
// contains exactly the markers of reachable code (SPIKES.md (b)/(c)). A marker in linked-but-never-
// taken code is kept, so the derived `requires` is a conservative superset — never an under-claim.

/** The prefix of every usage marker (`requires::MARKER_PREFIX` in the Rust SDK). */
export const MARKER_PREFIX = "\0BRREQ:";

/** `orm` subquery nodes (`related*`, `inSubquery`). */
export const ORM_SUBQUERY = "\0BRREQ:orm-subquery\0";
/** The `orm` `is-own` own-vs-base rank. */
export const ORM_OWN_PREF = "\0BRREQ:orm-own-pref\0";
/** The `count-distinct` aggregate. */
export const COUNT_DISTINCT = "\0BRREQ:count-distinct\0";
/** pgvector `distance` / `vector-literal`. */
export const ORM_VECTOR = "\0BRREQ:orm-vector\0";
/** A bound JSON document value (`sql-types.value.json`). */
export const SQL_JSON = "\0BRREQ:sql-json\0";
/** A streaming HTTP route. */
export const STREAMING = "\0BRREQ:streaming\0";

let sink: string | undefined;

/**
 * Record that the calling code needs `marker`'s token. Free at runtime; its only effect is that
 * the marker string stays in the bundle exactly when the caller does.
 */
export function mark(marker: string): void {
  sink = marker;
}

/** @internal The last marker recorded (tests). */
export function lastMark(): string | undefined {
  return sink;
}

/** The marker string for `token`: `"\0BRREQ:<token>\0"`. */
export function markerString(token: string): string {
  return `${MARKER_PREFIX}${token}\0`;
}
