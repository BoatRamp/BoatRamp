// A JSON canonicalizer that keeps every number's LEXEME (`1.0` stays `1.0`, never `1`): parse,
// sort object keys, re-emit compactly. Two documents canonicalize equal iff they are the same
// JSON with the same number spellings — how the arena parity test compares the TypeScript
// lowering's bytes with a fixture written by serde_json (whose `Value` sorts keys).

type J = null | boolean | string | { raw: string } | J[] | { [k: string]: J };

export function canonical(text: string): string {
  let i = 0;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i] as string)) i += 1;
  };
  const value = (): J => {
    ws();
    const c = text[i];
    if (c === "{") {
      i += 1;
      const o: { [k: string]: J } = {};
      ws();
      if (text[i] === "}") {
        i += 1;
        return o;
      }
      for (;;) {
        ws();
        const k = value() as string;
        ws();
        i += 1; // :
        o[k] = value();
        ws();
        if (text[i++] === "}") return o;
      }
    }
    if (c === "[") {
      i += 1;
      const a: J[] = [];
      ws();
      if (text[i] === "]") {
        i += 1;
        return a;
      }
      for (;;) {
        a.push(value());
        ws();
        if (text[i++] === "]") return a;
      }
    }
    if (c === '"') {
      const start = i;
      i += 1;
      while (text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      i += 1;
      return JSON.parse(text.slice(start, i)) as string;
    }
    const m = /^(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i));
    if (!m) throw new Error(`bad JSON at ${i}`);
    i += m[0].length;
    if (m[0] === "true") return true;
    if (m[0] === "false") return false;
    if (m[0] === "null") return null;
    return { raw: m[0] };
  };
  const emit = (v: J): string => {
    if (v === null || typeof v === "boolean") return String(v);
    if (typeof v === "string") return JSON.stringify(v);
    if (Array.isArray(v)) return `[${v.map(emit).join(",")}]`;
    if ("raw" in v && typeof v.raw === "string" && Object.keys(v).length === 1) return v.raw;
    const o = v as { [k: string]: J };
    return `{${Object.keys(o)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${emit(o[k] as J)}`)
      .join(",")}}`;
  };
  return emit(value());
}
