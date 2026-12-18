// Route matching with boatramp's own glob rules — the same as the host's `[[handlers]]` `route`
// (`boatramp_types::matcher::Pattern`) and the Rust SDK's router: `:name` one non-empty segment,
// `*` anything within a segment, `**` anything including `/` (at most one), matched anchored with
// longest-first backtracking. Methods follow the host's `route::method_matches`.

type Tok =
  | { t: "lit"; c: string }
  | { t: "param"; name: string }
  | { t: "star" }
  | { t: "splat" };

/** The captures of a matched pattern. */
export interface Captures {
  params: Record<string, string>;
  splat: string | undefined;
}

/** A compiled route pattern. */
export class Pattern {
  readonly #toks: Tok[];
  readonly source: string;

  private constructor(source: string, toks: Tok[]) {
    this.source = source;
    this.#toks = toks;
  }

  /** Compile; throws on a bad `:` placeholder, a second `**`, or `:splat`. */
  static compile(pattern: string): Pattern {
    const chars = [...pattern];
    const toks: Tok[] = [];
    let splat = false;
    let i = 0;
    while (i < chars.length) {
      const c = chars[i] as string;
      if (c === "*" && chars[i + 1] === "*") {
        if (splat) throw new Error(`${pattern}: at most one \`**\` allowed`);
        splat = true;
        toks.push({ t: "splat" });
        i += 2;
      } else if (c === "*") {
        toks.push({ t: "star" });
        i += 1;
      } else if (c === ":") {
        const start = i + 1;
        let j = start;
        while (j < chars.length && /^[A-Za-z0-9_]$/.test(chars[j] as string)) j += 1;
        if (j === start) throw new Error(`${pattern}: \`:\` must be followed by a name`);
        const name = chars.slice(start, j).join("");
        if (name === "splat") throw new Error(`${pattern}: \`:splat\` is reserved; use \`**\``);
        toks.push({ t: "param", name });
        i = j;
      } else {
        toks.push({ t: "lit", c });
        i += 1;
      }
    }
    return new Pattern(pattern, toks);
  }

  /** Match `path` (anchored), returning the captures. */
  matches(path: string): Captures | undefined {
    const p = [...path];
    const caps: Captures = { params: {}, splat: undefined };
    return Pattern.#go(this.#toks, 0, p, 0, caps) ? caps : undefined;
  }

  static #go(toks: Tok[], ti: number, p: string[], at: number, caps: Captures): boolean {
    const tok = toks[ti];
    if (tok === undefined) return at === p.length;
    if (tok.t === "lit") return p[at] === tok.c && Pattern.#go(toks, ti + 1, p, at + 1, caps);
    const crosses = tok.t === "splat";
    let end = at;
    while (end < p.length && (crosses || p[end] !== "/")) end += 1;
    const minLen = tok.t === "param" ? 1 : 0;
    for (let k = end; k >= at; k -= 1) {
      if (k - at < minLen) break;
      const trial: Captures = { params: { ...caps.params }, splat: caps.splat };
      const text = p.slice(at, k).join("");
      if (tok.t === "param") trial.params[tok.name] = text;
      else if (tok.t === "splat") trial.splat = text;
      if (Pattern.#go(toks, ti + 1, p, k, trial)) {
        caps.params = trial.params;
        caps.splat = trial.splat;
        return true;
      }
    }
    return false;
  }

  /**
   * Specificity for choosing among several matching routes: more literal characters first, then
   * no `**`, then fewer variable tokens. Compare with `compareSpecificity`.
   */
  specificity(): [number, boolean, number] {
    const literals = this.#toks.filter((t) => t.t === "lit").length;
    const splat = this.#toks.some((t) => t.t === "splat");
    const vars = this.#toks.length - literals;
    return [literals, !splat, -vars];
  }
}

/** `a > b` ⇒ positive. Lexicographic over the specificity tuple. */
export function compareSpecificity(
  a: [number, boolean, number],
  b: [number, boolean, number],
): number {
  if (a[0] !== b[0]) return a[0] - b[0];
  if (a[1] !== b[1]) return a[1] ? 1 : -1;
  return a[2] - b[2];
}

/** The host's canonical standard verbs (matched case-insensitively; others exactly). */
const STANDARD_METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/** Whether `declared` methods answer `method` — the host's `route::method_matches` rules. */
export function methodMatches(declared: readonly string[], method: string): boolean {
  return (
    declared.length === 0 ||
    declared.some((d) =>
      d === "*"
        ? true
        : STANDARD_METHODS.includes(d)
          ? d.toUpperCase() === method.toUpperCase()
          : d === method,
    )
  );
}

/** Whether a method token is well-formed (`*`, or ASCII alphanumerics and `-`). */
export function methodOk(m: string): boolean {
  return m === "*" || /^[A-Za-z0-9-]+$/.test(m);
}
