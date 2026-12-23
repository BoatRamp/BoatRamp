// The `boatramp:function-manifest` custom section, as a typed format — the TypeScript twin of
// `boatramp_sdk::manifest` (Rust). One JSON object per NDJSON line; the host reads every line of
// every section tolerantly, as a union (`requires`, `streaming` + http `triggers`, `subgraph`).
// The build tool appends lines (it never rewrites), so a derived `requires` stamp is one more line.

/** The custom-section name the host scans. */
export const SECTION = "boatramp:function-manifest";

/** What fires a manifest entry. Serialized as `{"on": "<kind>", ...}`. */
export type Trigger =
  | { on: "http"; route: string }
  | { on: "cron"; schedule: string }
  | { on: "queue"; channel: string; group?: string }
  | { on: "invoke"; name: string }
  | { on: "blob"; source: string }
  | { on: "webhook"; secret_env: string; timestamp_tolerance_secs?: number };

/**
 * The SDK's record of a handler a manifest line declares (`handler(...)` / `http(...)` in JS,
 * `#[handler]` / `#[http]` in Rust): what `boatramp function build` checks against the
 * registrations and `boatramp function routes` prints. Ignored by the host.
 */
export interface HandlerInfo {
  /** A stable identity: `module::fn` (Rust) / `<file>::<name>` (JS). */
  fn: string;
  /** The source file. */
  file?: string;
  /** The source line (always written). */
  line?: number;
  /** The route path pattern (absent for a single-function `http` handler). */
  route?: string;
  /** The allowed methods (empty = any). */
  methods?: string[];
  /** `required` / `optional`. */
  caller?: string;
  /** A single-function handler (receives every request). */
  http?: boolean;
  /**
   * A messaging consumer (`consumer(...)` / `#[consumer]`): its topic pattern, or `""` for the
   * topic-less consumer that receives every delivery no pattern claims. Absent for an HTTP handler.
   */
  consumer?: string;
  /** A `session(...)` / `#[session]` handler. */
  session?: boolean;
  /** A `tcpConnection(...)` / `#[tcp_connection]` handler. */
  tcp?: boolean;
}

/** One NDJSON line of the function manifest. */
export interface ManifestLine {
  name?: string;
  triggers?: Trigger[];
  streaming?: boolean;
  subgraph?: boolean;
  requires?: string[];
  authorize?: string;
  handler?: HandlerInfo;
  /** Appended by the build tool from the derivation (re-stamping replaces it). */
  derived?: boolean;
}

/**
 * The compact, newline-terminated JSON line, with defaults omitted and keys in the canonical
 * order (identical bytes to the Rust SDK's `ManifestLine::to_line`).
 */
export function toLine(line: ManifestLine): string {
  const out: Record<string, unknown> = {};
  if (line.name !== undefined) out.name = line.name;
  if (line.triggers && line.triggers.length > 0) out.triggers = line.triggers.map(canonicalTrigger);
  if (line.streaming) out.streaming = true;
  if (line.subgraph) out.subgraph = true;
  if (line.requires && line.requires.length > 0) {
    out.requires = [...new Set(line.requires)].sort();
  }
  if (line.authorize !== undefined) out.authorize = line.authorize;
  if (line.handler !== undefined) out.handler = canonicalHandler(line.handler);
  if (line.derived) out.derived = true;
  return JSON.stringify(out) + "\n";
}

function canonicalHandler(h: HandlerInfo): Record<string, unknown> {
  // The Rust `HandlerInfo` field order and skip rules (`line` is always written).
  const out: Record<string, unknown> = { fn: h.fn };
  if (h.file) out.file = h.file;
  out.line = h.line ?? 0;
  if (h.route !== undefined) out.route = h.route;
  if (h.methods && h.methods.length > 0) out.methods = [...h.methods];
  if (h.caller) out.caller = h.caller;
  if (h.http) out.http = true;
  if (h.consumer !== undefined) out.consumer = h.consumer;
  if (h.session) out.session = true;
  if (h.tcp) out.tcp = true;
  return out;
}

/** Parse NDJSON lines tolerantly (like the host): a line that is not an object is skipped. */
export function parseLines(payloadText: string): ManifestLine[] {
  const out: ManifestLine[] = [];
  for (const l of payloadText.split("\n")) {
    if (l.trim() === "") continue;
    try {
      const v: unknown = JSON.parse(l);
      if (v && typeof v === "object" && !Array.isArray(v)) out.push(v as ManifestLine);
    } catch {
      // tolerant
    }
  }
  return out;
}

function canonicalTrigger(t: Trigger): Trigger {
  switch (t.on) {
    case "http":
      return { on: "http", route: t.route };
    case "cron":
      return { on: "cron", schedule: t.schedule };
    case "queue":
      return t.group ? { on: "queue", channel: t.channel, group: t.group } : { on: "queue", channel: t.channel };
    case "invoke":
      return { on: "invoke", name: t.name };
    case "blob":
      return { on: "blob", source: t.source };
    case "webhook":
      return t.timestamp_tolerance_secs === undefined
        ? { on: "webhook", secret_env: t.secret_env }
        : { on: "webhook", secret_env: t.secret_env, timestamp_tolerance_secs: t.timestamp_tolerance_secs };
  }
}

/** The NDJSON payload for `lines`. */
export function payload(lines: ManifestLine[]): string {
  return lines.map(toLine).join("");
}
