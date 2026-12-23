// Declared triggers on the boatramp SDK (the TypeScript twin of examples/handlers/triggers-sdk):
// every kind the host fires reaches this one POST / handler; a deploy registers each only when its
// config grants it. `authorize: "trigger"` admits only host-fired requests.

import { handler, hostTrigger, text, trigger } from "@boatramp/sdk";
import * as kv from "@boatramp/sdk/kv";

handler(
  {
    route: "POST /",
    authorize: "trigger",
    triggers: [trigger.cron("* * * * *"), trigger.queue("jobs"), trigger.blob("uploads/"), trigger.webhook("boatramp:triggers-webhook", { toleranceSecs: 300 })],
  },
  (_ctx, req) => {
    const kind = hostTrigger(req) ?? "none";
    try {
      return text(`${kind} ${kv.increment(kv.open(), `hits-${kind}`)}\n`);
    } catch (e) {
      return text(`kv: ${(e as kv.KvError).kind ?? String(e)}`, 500);
    }
  },
);
