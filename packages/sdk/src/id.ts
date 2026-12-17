// `@boatramp/sdk/id` — identifiers. UUIDv7 (RFC 9562): a 48-bit Unix-millisecond timestamp, then
// random bits — time-ordered, so they index well as primary keys. Randomness comes from the
// runtime's `crypto.getRandomValues` (the host's `wasi:random`).

/** The 16 bytes of a new UUIDv7. */
export function uuidV7Bytes(nowMs: number = Date.now()): Uint8Array {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  let ms = BigInt(Math.max(0, Math.floor(nowMs)));
  for (let i = 5; i >= 0; i -= 1) {
    b[i] = Number(ms & 0xffn);
    ms >>= 8n;
  }
  b[6] = ((b[6] as number) & 0x0f) | 0x70; // version 7
  b[8] = ((b[8] as number) & 0x3f) | 0x80; // RFC 9562 variant
  return b;
}

/** A new UUIDv7 in its canonical text form (`xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx`). */
export function newV7(nowMs?: number): string {
  const h = [...uuidV7Bytes(nowMs)].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
