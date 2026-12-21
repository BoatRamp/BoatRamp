import { expect, test } from "vitest";
import { scanSource } from "../src/build/scan.js";

test("handler(...) and http(...) calls imported from the SDK are found, with their lines", () => {
  const src = [
    'import { handler as h, http, json } from "@boatramp/sdk";', // 1
    'import * as br from "@boatramp/sdk";', // 2
    "", // 3
    'export const list = h({ route: "GET /orders" }, () => json([]));', // 4
    'br.handler({ route: "/x" }, () => "x");', // 5
    "function later() {", // 6
    '  return h({ route: "/lazy" }, () => "");', // 7
    "}", // 8
    'const handler = (a: unknown) => a; handler({ route: "/not-the-sdk", authorize: "public" });', // 9 (a local, not the SDK's)
  ].join("\n");
  expect(scanSource("/p/src/a.ts", src)).toEqual([
    { file: "/p/src/a.ts", line: 4, kind: "handler", route: "GET /orders", binding: "list" },
    { file: "/p/src/a.ts", line: 5, kind: "handler", route: "/x", binding: undefined },
    { file: "/p/src/a.ts", line: 7, kind: "handler", route: "/lazy", binding: undefined },
  ]);
});

test("TypeScript lines are the author's lines (mapped back through the transform)", () => {
  const src = [
    'import { handler } from "@boatramp/sdk";',
    "interface Body {",
    "  total: number;",
    "  note?: string;",
    "}",
    "type Id = number;",
    "",
    'export const create = handler({ route: "POST /orders", authorize: "public" }, async (_ctx, req) => {',
    "  const b = (await req.json()) as Body;",
    "  return b.total;",
    "});",
  ].join("\n");
  const [d] = scanSource("/p/src/b.ts", src);
  expect(d?.line).toBe(8);
  expect(d?.binding).toBe("create");
});

test("a file that does not import the SDK declares nothing", () => {
  expect(scanSource("/p/x.js", 'function handler() {}\nhandler({ route: "/a" });')).toEqual([]);
});

test("connect.service(...) is a declaration (namespace or named import of @boatramp/sdk/connect)", () => {
  const src = [
    'import * as connect from "@boatramp/sdk/connect";',
    'import { service } from "@boatramp/sdk/connect";',
    "connect.service(Greeter, impl);",
    "service(Ticker, impl2);",
    'import { handler } from "@boatramp/sdk";',
    "other.service(X, y);",
  ].join("\n");
  expect(scanSource("/p/src/c.ts", src).map((d) => [d.kind, d.line])).toEqual([
    ["service", 3],
    ["service", 4],
  ]);
});
