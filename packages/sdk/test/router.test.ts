// Route matching parity with the HOST's own matcher: test/fixtures/route-matrix.json was generated
// from `boatramp_types::matcher::Pattern` + `route::method_matches` over a pattern × path matrix
// (the same spread the Rust SDK's router test checks against the host).
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { compareSpecificity, methodMatches, Pattern, pathIsCanonical } from "../src/router.js";

const matrix = JSON.parse(
  readFileSync(new URL("./fixtures/route-matrix.json", import.meta.url), "utf8"),
) as {
  cases: { pattern: string; path: string; match: { params: Record<string, string>; splat: string | null } | null }[];
  canonical: { path: string; canonical: boolean }[];
  bad: { pattern: string; error: boolean }[];
  methods: { declared: string[]; method: string; matches: boolean }[];
  specificity: { pattern: string; specificity: [number, boolean, number] }[];
};

test("ONE specificity order: the TS router ranks patterns exactly as the host does", () => {
  expect(matrix.specificity.length).toBeGreaterThan(8);
  for (const { pattern, specificity: [literals, noSplat, vars] } of matrix.specificity) {
    expect(Pattern.compile(pattern).specificity(), pattern).toEqual([literals, noSplat, -vars]);
  }
});

describe("route patterns match like the host", () => {
  test.each(matrix.cases)("$pattern vs $path", ({ pattern, path, match }) => {
    const got = Pattern.compile(pattern).matches(path);
    if (match === null) {
      expect(got).toBeUndefined();
    } else {
      expect(got?.params).toEqual(match.params);
      expect(got?.splat ?? null).toEqual(match.splat);
    }
  });

  test("bad patterns are refused like the host refuses them", () => {
    for (const b of matrix.bad) {
      expect(() => Pattern.compile(b.pattern)).toThrow();
      expect(b.error).toBe(true);
    }
  });

  test("dot-segment, encoded and backslash paths are covered, and refused like the host", () => {
    const paths = new Set(matrix.cases.map((c) => c.path));
    for (const p of ["/orders/../admin", "/orders/%2e%2e/admin", "/orders/.%2e/admin", "/orders\\7"]) {
      expect(paths.has(p), p).toBe(true);
    }
    expect(matrix.canonical.length).toBe(paths.size);
    for (const { path, canonical } of matrix.canonical) {
      expect(pathIsCanonical(path), path).toBe(canonical);
    }
  });

  test.each(matrix.methods)("methods $declared vs $method", ({ declared, method, matches }) => {
    expect(methodMatches(declared, method)).toBe(matches);
  });
});

test("specificity: more literals, then no **, then fewer variables", () => {
  const s = (p: string) => Pattern.compile(p).specificity();
  expect(compareSpecificity(s("/orders/new"), s("/orders/:id"))).toBeGreaterThan(0);
  expect(compareSpecificity(s("/orders/:id"), s("/orders/**"))).toBeGreaterThan(0);
  expect(compareSpecificity(s("/a/*"), s("/a/**"))).toBeGreaterThan(0);
  expect(compareSpecificity(s("/a/:x"), s("/a/:x"))).toBe(0);
});

// Adversarial paths are matched in bounded work: the step count stays within
// `4 · (tokens + 1) · (chars + 1)` (an operation bound, not a wall clock — load-robust), where the
// old backtracking matcher took 1.5 s on a 16k path. Parity with the Rust SDK's
// `adversarial_paths_match_in_bounded_work`.
test.each([
  ["/x-:a-:b", `/x-${"-".repeat(600)}`],
  ["/x-:a-:b", `/x-${"-".repeat(600)}y`],
  ["/x-:a-:b-:c-:d", `/x-${"-a".repeat(4000)}`],
  ["/**/raw", `/${"a/".repeat(4000)}`],
  ["/*a*a*a*b", `/${"a".repeat(8000)}`],
  ["/:a/**/:b/*.json", `/${"a/".repeat(4000)}`],
  ["/x-:a-:b", `/x-${"-".repeat(16000)}`],
])("%s matches a hostile path in bounded work", (pattern, path) => {
  const p = Pattern.compile(pattern);
  const [, ops] = p.matchCounting(path);
  const n = [...path].length;
  expect(ops).toBeLessThanOrEqual(4 * (p.tokenCount + 1) * (n + 1));
});
