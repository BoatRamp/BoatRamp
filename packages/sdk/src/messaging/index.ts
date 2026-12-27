// `@boatramp/sdk/messaging` — publish to topics, consume deliveries, read topic gauges.
//
// - Produce (`boatramp:handlers/messaging-producer`): `publish` / `publishJson`, a `Message` with
//   ONE delivery option (`delay` / `ttl` / `priority`), and an all-or-nothing `batch`.
// - Fan out live, store nothing: `publishEphemeral` / `publishEphemeralJson` go only to the stream
//   subscribers attached right now (presence, live typing); nobody listening = dropped.
// - Consume: `consumer({ topic }, fn)` (re-exported here from the package root) — the host calls
//   the component once per delivered message; returning acks, throwing redelivers.
// - Observe: `stats.get` / `stats.groups` (`boatramp:handlers/messaging-stats`).
//
//   import * as messaging from "@boatramp/sdk/messaging";
//   messaging.publish("orders/created", "42");
//   messaging.Message.json("orders/reminder", order).delay(3_600_000).send();

//
// This entry module only RE-EXPORTS, so a bundle that only reads stats (or only consumes) drops the
// producer module — and its `messaging-producer` import (esbuild keeps every external import of a
// module it keeps).

export { type ConsumerDef, type ConsumerFn, type ConsumerOptions, consumer, Delivered, deliver } from "../consumer.js";
export {
  batch,
  type Delivery,
  Message,
  MessagingError,
  type MessagingErrorKind,
  publish,
  publishJson,
} from "./producer.js";
export { publishEphemeral, publishEphemeralJson } from "./ephemeral.js";
export * as stats from "./stats.js";
