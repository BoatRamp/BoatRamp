// Cross-language arena parity (plan §3.5): every `crates/boatramp-sdk/fixtures/orm/*.json`
// fixture's `arena` — what the Rust SDK lowers the query to — must be exactly what the TypeScript
// builder for that case (test/orm-cases.ts) lowers to: the same JSON with the same number
// spellings (`arenaJson` writes serde_json's bytes; the fixture's `Value` sorts keys, so both are
// canonicalized with sorted keys and raw number lexemes before comparing).
//
// BOATRAMP_ORM_FIXTURES=<dir> points the test at another fixture directory (e.g. a sibling
// checkout's). BOATRAMP_BLESS=1 writes the `arena` of fixtures this side owns (RUST_BUILDERS).
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, test } from "vitest";
import { arenaJson, type Op } from "../src/orm/index.js";
import { canonical } from "./canonical-json.js";
import { CASES, RUST_BUILDERS } from "./orm-cases.js";

const dir =
  process.env.BOATRAMP_ORM_FIXTURES ??
  fileURLToPath(new URL("../../../crates/boatramp-sdk/fixtures/orm/", import.meta.url));

function pretty(op: Op): string {
  // serde_json::to_string_pretty of a sorted-key Value, which the Rust fixture writer emits.
  const sorted = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(sorted)
      : v && typeof v === "object"
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((k) => [k, sorted((v as Record<string, unknown>)[k])]),
          )
        : v;
  return JSON.stringify(sorted(JSON.parse(arenaJson(op))), null, 2);
}

if (process.env.BOATRAMP_BLESS) {
  for (const [name, [description, builder]] of Object.entries(RUST_BUILDERS)) {
    const op = (CASES[name] as () => Op)();
    const doc = { arena: "__ARENA__", builder, description, name, scope: null };
    const text = JSON.stringify(doc, null, 2).replace(
      '"__ARENA__"',
      pretty(op).replace(/\n/g, "\n  "),
    );
    writeFileSync(join(dir, `${name}.json`), `${text}\n`);
  }
}

const files = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".json")).sort() : [];

describe("orm fixtures: the TypeScript lowering equals the shared arena", () => {
  test("the fixture directory exists and every fixture has a TypeScript builder", () => {
    expect(files.length).toBeGreaterThan(0);
    const missing = files.map((f) => f.replace(/\.json$/, "")).filter((n) => !(n in CASES));
    expect(missing, "fixtures without a TypeScript builder in test/orm-cases.ts").toEqual([]);
  });

  test.each(files)("%s", (file) => {
    const doc = JSON.parse(readFileSync(join(dir, file), "utf8")) as { name: string };
    const raw = readFileSync(join(dir, file), "utf8");
    // The fixture's `arena` text, sliced out raw so its number lexemes survive.
    const start = raw.indexOf('"arena"');
    expect(start, "fixture has an arena").toBeGreaterThanOrEqual(0);
    const arenaText = extractValue(raw, raw.indexOf(":", start) + 1);
    const ours = arenaJson((CASES[doc.name] as () => Op)());
    expect(canonical(ours)).toBe(canonical(arenaText));
  });
});

/** The JSON value starting at `from` (balanced braces/brackets, string-aware). */
function extractValue(text: string, from: number): string {
  let i = from;
  while (/\s/.test(text[i] as string)) i += 1;
  const start = i;
  let depth = 0;
  let inStr = false;
  for (; i < text.length; i += 1) {
    const c = text[i];
    if (inStr) {
      if (c === "\\") i += 1;
      else if (c === '"') inStr = false;
    } else if (c === '"') inStr = true;
    else if (c === "{" || c === "[") depth += 1;
    else if (c === "}" || c === "]") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  throw new Error("unbalanced arena");
}

describe("every TypeScript case lowers to a valid post-order arena", () => {
  test.each(Object.keys(CASES))("%s", (name) => {
    const op = (CASES[name] as () => Op)();
    if (op.op === "promote") return;
    checkPostOrder(op.query as unknown as Record<string, unknown>);
  });
});

/** Every child index is strictly below its parent's, and every reference is in range. */
export function checkPostOrder(q: Record<string, unknown>): void {
  const exprs = (q.exprs ?? []) as { tag: string; val?: Record<string, unknown> | number[] | number }[];
  const preds = (q.preds ?? []) as { tag: string; val: unknown }[];
  const e = (i: unknown, parent: number) => {
    expect(typeof i).toBe("number");
    expect(i as number).toBeLessThan(parent);
  };
  const p = e;
  exprs.forEach((n, idx) => {
    const v = n.val as Record<string, unknown> | undefined;
    switch (n.tag) {
      case "aggregate":
        e(v?.arg, idx);
        break;
      case "binary":
      case "distance":
      case "json-extract-dyn":
      case "json-concat":
        e(v?.left, idx);
        e(v?.right, idx);
        break;
      case "call":
        for (const a of v?.args as number[]) e(a, idx);
        break;
      case "json-extract":
        e(v?.base, idx);
        break;
      case "case-expr":
        for (const b of v?.branches as { when: number; then: number }[]) {
          expect(b.when).toBeLessThan(preds.length);
          e(b.then, idx);
        }
        if (v?.otherwise !== undefined) e(v?.otherwise, idx);
        break;
      default:
        break;
    }
  });
  preds.forEach((n, idx) => {
    const v = n.val as Record<string, unknown> | number[] | number;
    switch (n.tag) {
      case "conj":
      case "disj":
        for (const c of v as number[]) p(c, idx);
        break;
      case "negate":
        p(v, idx);
        break;
      case "in-subquery":
        p((v as Record<string, unknown>).filter, idx);
        expect((v as Record<string, unknown>).expr as number).toBeLessThan(exprs.length);
        break;
      default:
        for (const k of ["left", "right", "expr", "low", "high"]) {
          const x = (v as Record<string, unknown>)[k];
          if (x !== undefined) expect(x as number).toBeLessThan(exprs.length);
        }
    }
  });
}
