// Route matching with boatramp's own glob rules — the same as the host's `[[handlers]]` `route`
// (`boatramp_types::matcher::Pattern`) and the Rust SDK's router: `:name` one non-empty segment,
// `*` anything within a segment, `**` anything including `/` (at most one), matched anchored with
// the host regex's leftmost-first (longest-first) captures, in linear work per token. Methods follow
// the host's `route::method_matches`.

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
    return this.matchCounting(path)[0];
  }

  /**
   * @internal `matches`, plus the number of elementary steps it took — bounded by
   * `4 · (tokens + 1) · (chars + 1)` whatever the input (parity with the Rust SDK).
   *
   * The captures are the host's leftmost-first regex captures: at each variable token the LONGEST
   * extent after which the rest of the pattern still matches. Instead of backtracking (polynomial
   * on hostile paths), a backward pass computes, per token and position, whether the pattern's
   * suffix can match the path's suffix (linear per token); the captures are then read off in one
   * forward pass as index ranges and materialised once, on success.
   */
  matchCounting(path: string): [Captures | undefined, number] {
    const p = [...path];
    const n = p.length;
    const toks = this.#toks;
    const t = toks.length;
    let ops = 0;
    // segEnd[i]: the first `/` at or after i (n when none).
    const segEnd = new Int32Array(n + 1);
    segEnd[n] = n;
    for (let i = n - 1; i >= 0; i -= 1) {
      ops += 1;
      segEnd[i] = p[i] === "/" ? i : (segEnd[i + 1] as number);
    }
    // can[ti][pos]: toks[ti..] matches p[pos..].
    const can: Uint8Array[] = [];
    for (let ti = 0; ti <= t; ti += 1) can.push(new Uint8Array(n + 1));
    (can[t] as Uint8Array)[n] = 1;
    const firstTrue = new Int32Array(n + 2);
    for (let ti = t - 1; ti >= 0; ti -= 1) {
      const tok = toks[ti] as Tok;
      const cur = can[ti] as Uint8Array;
      const next = can[ti + 1] as Uint8Array;
      if (tok.t === "lit") {
        for (let pos = 0; pos < n; pos += 1) {
          ops += 1;
          cur[pos] = p[pos] === tok.c && next[pos + 1] === 1 ? 1 : 0;
        }
        continue;
      }
      // firstTrue[k]: the smallest k' >= k with next[k'] (n + 1 when none).
      firstTrue[n + 1] = n + 1;
      for (let k = n; k >= 0; k -= 1) {
        ops += 1;
        firstTrue[k] = next[k] === 1 ? k : (firstTrue[k + 1] as number);
      }
      const min = tok.t === "param" ? 1 : 0;
      for (let pos = 0; pos <= n; pos += 1) {
        ops += 1;
        const end = tok.t === "splat" ? n : (segEnd[pos] as number);
        cur[pos] = pos + min <= end && (firstTrue[pos + min] as number) <= end ? 1 : 0;
      }
    }
    if ((can[0] as Uint8Array)[0] !== 1) return [undefined, ops];
    // Forward pass: the longest extent at each variable token, as index ranges.
    const caps: Captures = { params: {}, splat: undefined };
    let pos = 0;
    for (let ti = 0; ti < t; ti += 1) {
      const tok = toks[ti] as Tok;
      if (tok.t === "lit") {
        pos += 1;
        continue;
      }
      const next = can[ti + 1] as Uint8Array;
      let k = tok.t === "splat" ? n : (segEnd[pos] as number);
      while (next[k] !== 1) {
        ops += 1;
        k -= 1;
      }
      if (tok.t === "param") caps.params[tok.name] = p.slice(pos, k).join("");
      else if (tok.t === "splat") caps.splat = p.slice(pos, k).join("");
      pos = k;
    }
    return [caps, ops];
  }

  /** @internal The number of tokens (for the bounded-work tests). */
  get tokenCount(): number {
    return this.#toks.length;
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

/** The longest request path (UTF-8 bytes) the router matches; longer is `414` before any matching. */
export const MAX_PATH_BYTES = 8 * 1024;

/** `.` / `..`, each dot possibly percent-encoded as `%2e` / `%2E`. */
function isDotSegment(seg: string): boolean {
  const l = seg.toLowerCase();
  return l === "." || l === "%2e" || l === ".." || l === ".%2e" || l === "%2e." || l === "%2e%2e";
}

/**
 * Whether a raw request path is canonical for routing: no `.` / `..` segment — also spelled with
 * `%2e` / `%2E` — and no backslash. The host refuses a non-canonical path to a handler route `400`
 * before dispatch, and so does the SDK (parity: `boatramp_sdk::path_is_canonical`,
 * `boatramp_types::route::handler_path_is_canonical`).
 */
export function pathIsCanonical(path: string): boolean {
  return !path.includes("\\") && !path.split("/").some(isDotSegment);
}
