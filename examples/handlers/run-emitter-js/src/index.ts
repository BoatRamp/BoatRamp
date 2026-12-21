// A durable-run emitter and attacher on the boatramp SDK (the TypeScript twin of
// examples/handlers/run-emitter): the same routes, the same responses.

import { handler, HttpError, text } from "@boatramp/sdk";
import * as run from "@boatramp/sdk/run";

function notFound(e: unknown): never {
  if (e instanceof run.RunError && e.kind === "not-found") throw new HttpError(404, "no such run");
  throw e;
}

handler({ route: "POST /runs", authorize: "public" }, (_ctx, req) => {
  const r = run.create();
  for (let step = 1; step <= 3; step += 1) r.progress({ step });
  if (!new URL(req.url).searchParams.has("hold")) r.result({ done: true });
  return text(r.id);
});

handler({ route: "GET /runs/:id", authorize: "public" }, (_ctx, req) => {
  const after = new URL(req.url).searchParams.get("after");
  let out = "";
  try {
    for (const e of run.attach(req.params.id as string, after === null ? undefined : BigInt(after))) {
      out += `${e.seq} ${e.kind} ${new TextDecoder().decode(e.payload)}\n`;
    }
  } catch (e) {
    notFound(e);
  }
  return text(out);
});

handler({ route: "POST /runs/:id/cancel", authorize: "public" }, (_ctx, req) => {
  try {
    run.open(req.params.id as string).cancel();
  } catch (e) {
    notFound(e);
  }
  return text("cancelled");
});

handler({ route: "POST /runs/:id/emit", authorize: "public" }, (_ctx, req) => {
  try {
    return text(`emitted ${run.open(req.params.id as string).progress({ late: true })}`);
  } catch (e) {
    if (e instanceof run.RunError && e.isStop) return text(`stop: ${e.kind}`);
    notFound(e);
  }
});

handler({ route: "GET /runs/:id/status", authorize: "public" }, (_ctx, req) => {
  try {
    return text(run.open(req.params.id as string).status());
  } catch (e) {
    notFound(e);
  }
});
