// A messaging consumer on the boatramp SDK: the host calls it once per delivered message. It counts
// deliveries in the `kv` store, keyed by topic (so a test can observe at-least-once delivery); a
// message whose payload is exactly `fail` throws — exercising the redelivery + dead-letter path.
// It registers no HTTP handler, so the component exposes ONLY the messaging-handler entry point.
// (The TypeScript twin of examples/handlers/event-consumer.)

import { consumer } from "@boatramp/sdk";
import * as kv from "@boatramp/sdk/kv";

consumer((msg) => {
  // A poison-pill payload always fails, so the dispatcher retries it and eventually dead-letters it.
  if (msg.text() === "fail") throw new Error("intentional consumer failure");
  // One counter per topic, incremented once per successful delivery.
  kv.increment(kv.open(), `delivered/${msg.topic}`);
});
