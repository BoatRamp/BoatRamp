// The `requires` derivation table — the TypeScript mirror of the Rust SDK's single
// `boatramp_sdk::requires::TABLE` (ratified D3, plan §3.3). The SAME rows, in the same order:
// `packages/sdk/requires-table.json` is the shared contract, asserted equal to this module by the
// vitest suite and equal to the Rust `TABLE` by `crates/boatramp-sdk/tests/ts_requires_table.rs`.

/** Where a token's need is observed in a built component. */
export type Source =
  | { import: string }
  | { function: { interface: string; function: string } }
  | { export: string }
  | "marker";

/** One table row: observing `source` means the component requires `token`. */
export interface Entry {
  source: Source;
  token: string;
}

const imp = (i: string, token: string): Entry => ({ source: { import: i }, token });
const marker = (token: string): Entry => ({ source: "marker", token });

/** The derivation table. */
export const TABLE: readonly Entry[] = [
  // Interface-level: importing the interface is the need.
  imp("boatramp:handlers/messaging-stats", "messaging-stats"),
  imp("boatramp:handlers/blob-upload", "blob-upload"),
  imp("boatramp:handlers/blob-list", "blob-list"),
  imp("boatramp:handlers/tenancy", "tenancy"),
  imp("boatramp:handlers/session", "session"),
  imp("boatramp:handlers/tcp-connection-context", "tcp-connection-context"),
  imp("boatramp:handlers/tcp-egress", "tcp-egress"),
  imp("boatramp:handlers/dns-resolve", "dns-resolve"),
  imp("boatramp:handlers/http-egress", "http-egress"),
  imp("boatramp:handlers/dns-publish", "dns-publish"),
  imp("boatramp:handlers/egress-register", "egress-register"),
  imp("boatramp:handlers/run", "run"),
  imp("wasi:sockets/tcp", "wasi:sockets"),
  // Function-level: one function of an interface is its own feature.
  {
    source: { function: { interface: "boatramp:handlers/tenancy", function: "current-principal" } },
    token: "tenancy-persona",
  },
  {
    source: {
      function: { interface: "boatramp:handlers/tenancy", function: "current-principal-issuer" },
    },
    token: "tenancy-persona-issuer",
  },
  {
    source: {
      function: { interface: "boatramp:handlers/messaging-producer", function: "publish-ephemeral" },
    },
    token: "messaging-ephemeral",
  },
  // Export-level.
  { source: { export: "boatramp:handlers/session-handler" }, token: "session" },
  { source: { export: "boatramp:handlers/tcp-connection-handler" }, token: "tcp-listener" },
  // Value-level: only a usage marker can reveal these.
  marker("orm-subquery"),
  marker("orm-own-pref"),
  marker("count-distinct"),
  marker("orm-vector"),
  marker("sql-json"),
  marker("streaming"),
];

/** What a built component was observed to use. */
export interface Usage {
  /** Imported interfaces, unversioned (`boatramp:handlers/sql-query`). */
  imports: ReadonlySet<string>;
  /** Imported functions, `interface#function` (unversioned interface). */
  functions: ReadonlySet<string>;
  /** Exported interfaces, unversioned. */
  exports: ReadonlySet<string>;
  /** Value-level usage-marker tokens. */
  markers: ReadonlySet<string>;
}

/** The `requires` tokens derived from `usage` (sorted, deduplicated). */
export function deriveRequires(usage: Usage): string[] {
  const out = new Set<string>();
  for (const e of TABLE) {
    const s = e.source;
    let hit: boolean;
    if (s === "marker") hit = usage.markers.has(e.token);
    else if ("import" in s) hit = usage.imports.has(s.import);
    else if ("function" in s) hit = usage.functions.has(`${s.function.interface}#${s.function.function}`);
    else hit = usage.exports.has(s.export);
    if (hit) out.add(e.token);
  }
  return [...out].sort();
}

/** Every distinct token the table can derive, sorted. */
export function tokens(): string[] {
  return [...new Set(TABLE.map((e) => e.token))].sort();
}

/** `package:name/iface@1.2.3` → `package:name/iface`. */
export function unversioned(id: string): string {
  const at = id.indexOf("@");
  return at < 0 ? id : id.slice(0, at);
}
