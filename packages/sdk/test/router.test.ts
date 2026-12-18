// Route matching parity with the HOST's own matcher: test/fixtures/route-matrix.json was generated
// from `boatramp_types::matcher::Pattern` + `route::method_matches` over a pattern × path matrix
// (the same spread the Rust SDK's router test checks against the host).
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import { compareSpecificity, methodMatches, Pattern } from "../src/router.js";

const matrix = JSON.parse(
  readFileSync(new URL("./fixtures/route-matrix.json", import.meta.url), "utf8"),
) as {
  cases: { pattern: string; path: string; match: { params: Record<string, string>; splat: string | null } | null }[];
  bad: { pattern: string; error: boolean }[];
  methods: { declared: string[]; method: string; matches: boolean }[];
};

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
