// Wasm custom sections: what the build appends to a component (never rewriting anything there).

import { type ManifestLine, payload, SECTION } from "../manifest.js";

/** The custom section carrying the surviving SDK markers (usage + handler registration). */
export const USAGE_SECTION = "boatramp:sdk-usage";

/** The prefix of a handler registration marker: `"\0BRHANDLER:<fn>\0"` (the Rust SDK's). */
export const HANDLER_MARKER_PREFIX = "\0BRHANDLER:";

function leb128(n: number, out: number[]): void {
  let v = n;
  do {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    if (v !== 0) byte |= 0x80;
    out.push(byte);
  } while (v !== 0);
}

/** An encoded custom section: id `0`, LEB128 size, LEB128-prefixed name, then `data`. */
export function customSection(name: string, data: Uint8Array): Uint8Array {
  const nameBytes = new TextEncoder().encode(name);
  const head: number[] = [];
  leb128(nameBytes.length, head);
  const bodyLen = head.length + nameBytes.length + data.length;
  const out: number[] = [0x00];
  leb128(bodyLen, out);
  const sec = new Uint8Array(out.length + bodyLen);
  sec.set(out, 0);
  sec.set(head, out.length);
  sec.set(nameBytes, out.length + head.length);
  sec.set(data, out.length + head.length + nameBytes.length);
  return sec;
}

/** A `boatramp:function-manifest` section carrying `lines` (NDJSON). */
export function manifestSection(lines: ManifestLine[]): Uint8Array {
  return customSection(SECTION, new TextEncoder().encode(payload(lines)));
}

/** The usage section: each marker string, NUL-delimited, exactly as the Rust markers are. */
export function usageSection(markers: string[]): Uint8Array {
  return customSection(USAGE_SECTION, new TextEncoder().encode(markers.join("")));
}

/** Every custom section named `name` at the TOP level of a component/module (payload bytes). */
export function readTopLevelSections(bytes: Uint8Array, name: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  let i = 8; // magic + version/layer
  const readLeb = (): number => {
    let result = 0;
    let shift = 0;
    for (;;) {
      const b = bytes[i++] as number;
      result += (b & 0x7f) * 2 ** shift;
      if ((b & 0x80) === 0) return result;
      shift += 7;
    }
  };
  const dec = new TextDecoder();
  while (i < bytes.length) {
    const id = bytes[i++];
    const size = readLeb();
    const end = i + size;
    if (id === 0) {
      const nlen = readLeb();
      const n = dec.decode(bytes.subarray(i, i + nlen));
      if (n === name) out.push(bytes.subarray(i + nlen, end));
    }
    i = end;
  }
  return out;
}
