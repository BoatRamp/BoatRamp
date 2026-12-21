// A single-function handler on the boatramp SDK that uses the `kv` store: each request atomically
// increments a `hits` counter in the default bucket and returns its new value. The host scopes the
// bucket to the calling site (`hkv/{site}/`). (The TypeScript twin of examples/handlers/kv-counter.)

import { http, text } from "@boatramp/sdk";
import * as kv from "@boatramp/sdk/kv";

http(() => {
  let bucket: kv.Bucket;
  try {
    bucket = kv.open();
  } catch (e) {
    // Surface a binding failure (e.g. capability not granted) as a 500 carrying the cause.
    return text(`open: ${(e as kv.KvError).kind ?? String(e)}`, 500);
  }
  try {
    return text(`hits=${kv.increment(bucket, "hits")}\n`);
  } catch (e) {
    return text(`increment: ${(e as kv.KvError).kind ?? String(e)}`, 500);
  }
}, { authorize: "public" });
