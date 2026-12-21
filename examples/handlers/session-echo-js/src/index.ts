// A duplex session on the boatramp SDK (the TypeScript twin of examples/handlers/session-echo-sdk):
// each inbound frame is echoed back as `echo#<n>:<frame>`, where `n` counts frames across
// re-entries (restored from the checkpoint — nothing in memory survives a re-entry); a `cancel`
// frame closes the session. The checkpoint is the count as 4 little-endian bytes.

import { session } from "@boatramp/sdk";
import * as s from "@boatramp/sdk/session";

const dec = new TextDecoder();

session((input) => {
  const r = input.resumed;
  let count = r && r.length === 4 ? new DataView(r.buffer, r.byteOffset, 4).getUint32(0, true) : 0;
  for (const frame of input.frames) {
    if (dec.decode(frame) === "cancel") {
      s.close("client cancel");
      return;
    }
    count += 1;
    const prefix = new TextEncoder().encode(`echo#${count}:`);
    const out = new Uint8Array(prefix.length + frame.length);
    out.set(prefix);
    out.set(frame, prefix.length);
    s.send(out);
  }
  const cp = new Uint8Array(4);
  new DataView(cp.buffer).setUint32(0, count, true);
  s.checkpoint(cp);
});
