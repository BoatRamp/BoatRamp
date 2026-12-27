// Ephemeral (fan-out only) publishing for `@boatramp/sdk/messaging`
// (`boatramp:handlers/messaging-ephemeral`, WIT 0.18.0).
//
// Its OWN module and host interface: a bundle that never calls `publishEphemeral` drops this module
// — and its `messaging-ephemeral` import — so a producer that does not use it keeps running on a
// host older than 0.81 (the import is what makes a component need the newer host).

import { publishEphemeral as hostPublishEphemeral } from "boatramp:handlers/messaging-ephemeral";
import { bytes, fail } from "./error.js";

/**
 * Publish `data` (a string is sent as UTF-8) to `topic` **ephemerally**: hand it to the live stream
 * subscribers attached right now (an SSE / WebSocket / Connect / GraphQL-subscription stream over the
 * topic) and store nothing — no queue record, no consumer delivery, no TTL or dead-letter. If nobody
 * is listening it is dropped. Meant for presence and live-typing data that is worthless once stale;
 * anything that must arrive goes through `publish`.
 *
 * Returns how many live subscribers **on this node** it was handed to (`0` = nobody here was
 * listening). Best effort and at most once: a subscriber whose buffer is full skips it, and in a
 * cluster the copies relayed to other nodes' subscribers are not counted. An ephemeral event has no
 * event id, so a client reconnecting with `Last-Event-ID` is never replayed it. Same topic
 * namespacing, grant and rate limit as `publish`. Requires the host's `messaging-ephemeral` feature
 * (`boatramp function build` derives it).
 *
 *   const watching = messaging.publishEphemeral("bus:doc/42/presence", JSON.stringify({ user, typing: true }));
 */
export function publishEphemeral(topic: string, data: Uint8Array | string): number {
  try {
    return hostPublishEphemeral(topic, bytes(data));
  } catch (e) {
    fail(e, `publish-ephemeral ${JSON.stringify(topic)}`);
  }
}

/** `publishEphemeral` with `value` serialized as JSON. */
export function publishEphemeralJson(topic: string, value: unknown): number {
  return publishEphemeral(topic, JSON.stringify(value));
}

