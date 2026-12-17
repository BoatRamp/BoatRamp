// A minimal source-map v3 reader: generated position → original line (enough to report a
// TypeScript declaration at the line the author wrote).

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function decodeVlq(s: string): number[] {
  const out: number[] = [];
  let value = 0;
  let shift = 0;
  for (const ch of s) {
    const d = B64.indexOf(ch);
    if (d < 0) throw new Error(`bad base64 VLQ digit ${ch}`);
    value += (d & 31) << shift;
    if (d & 32) {
      shift += 5;
    } else {
      out.push(value & 1 ? -(value >>> 1) : value >>> 1);
      value = 0;
      shift = 0;
    }
  }
  return out;
}

/** Segments per generated line: `[genCol, srcIndex, origLine(0-based), origCol]`. */
export class SourceMap {
  readonly #lines: [number, number, number, number][][];

  constructor(json: { mappings: string }) {
    this.#lines = [];
    let src = 0;
    let line = 0;
    let col = 0;
    for (const lineText of json.mappings.split(";")) {
      const segs: [number, number, number, number][] = [];
      let genCol = 0;
      for (const seg of lineText.split(",")) {
        if (seg === "") continue;
        const f = decodeVlq(seg);
        genCol += f[0] ?? 0;
        if (f.length >= 4) {
          src += f[1] ?? 0;
          line += f[2] ?? 0;
          col += f[3] ?? 0;
          segs.push([genCol, src, line, col]);
        }
      }
      this.#lines.push(segs);
    }
  }

  /** The original 1-based line for a generated 1-based line / 0-based column. */
  originalLine(genLine: number, genCol: number): number | undefined {
    const segs = this.#lines[genLine - 1];
    if (!segs || segs.length === 0) return undefined;
    let best = segs[0] as [number, number, number, number];
    for (const s of segs) {
      if (s[0] <= genCol) best = s;
      else break;
    }
    return best[2] + 1;
  }
}
