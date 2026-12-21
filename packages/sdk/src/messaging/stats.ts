// `stats` — read-only per-topic gauges (`boatramp:handlers/messaging-stats`): dead letters,
// backlog, in-flight, and per-consumer-group depths. Deny-by-default; tenant-scoped by the host.
// A plain topic names the component's own namespace; a `bus:` topic must be one of the component's
// declared `stats_topics` templates, written WITH its literal `{tenant}` placeholder.

import { get as hostGet, groups as hostGroups } from "boatramp:handlers/messaging-stats";
import { CapabilityError, rethrowHost } from "../error.js";

/** A topic's gauges (64-bit counts, as `bigint`). */
export interface TopicStats {
  /** Dead-lettered messages retained on the topic. */
  deadLetterCount: bigint;
  /** Queued messages (claimable or leased) — the backlog. */
  backlog: bigint;
  /** Leased-but-unacked messages. */
  inFlight: bigint;
}

/** One consumer group's gauges (64-bit counts, as `bigint`). */
export interface GroupStats {
  group: string;
  inFlight: bigint;
  lag: bigint;
}

/**
 * Why a stats read was refused — the host's `stats-error`, every case kept: `access-denied`,
 * `not-declared` (not a declared template, or a `bus:` template without a resolved tenant),
 * `other`.
 */
export type StatsErrorKind = "access-denied" | "not-declared" | "other";

/** A refused stats read. */
export class StatsError extends CapabilityError<StatsErrorKind> {
  constructor(kind: StatsErrorKind, detail = "", context?: string) {
    super("messaging-stats", kind, detail, context);
    this.name = "StatsError";
  }
}

function fail(e: unknown, context: string): never {
  rethrowHost(e, (kind, detail) => new StatsError(kind as StatsErrorKind, detail, context), "other");
}

/** The gauges for `topic`. */
export function get(topic: string): TopicStats {
  try {
    const s = hostGet(topic);
    return { deadLetterCount: s.deadLetterCount, backlog: s.backlog, inFlight: s.inFlight };
  } catch (e) {
    fail(e, `get ${JSON.stringify(topic)}`);
  }
}

/** The per-group gauges for a grouped `topic` (empty for a work-queue topic). */
export function groups(topic: string): GroupStats[] {
  try {
    return hostGroups(topic).map((g) => ({ group: g.group, inFlight: g.inFlight, lag: g.lag }));
  } catch (e) {
    fail(e, `groups ${JSON.stringify(topic)}`);
  }
}
