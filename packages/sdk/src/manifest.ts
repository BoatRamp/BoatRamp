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
  | { on: "queue"; channel: string }
  | { on: "invoke"; name: string }
  | { on: "blob"; source: string };

/** One NDJSON line of the function manifest. */
export interface ManifestLine {
  name?: string;
  triggers?: Trigger[];
  streaming?: boolean;
  subgraph?: boolean;
  requires?: string[];
  authorize?: string;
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
  return JSON.stringify(out) + "\n";
}

function canonicalTrigger(t: Trigger): Trigger {
  switch (t.on) {
    case "http":
      return { on: "http", route: t.route };
    case "cron":
      return { on: "cron", schedule: t.schedule };
    case "queue":
      return { on: "queue", channel: t.channel };
    case "invoke":
      return { on: "invoke", name: t.name };
    case "blob":
      return { on: "blob", source: t.source };
  }
}

/** The NDJSON payload for `lines`. */
export function payload(lines: ManifestLine[]): string {
  return lines.map(toLine).join("");
}
