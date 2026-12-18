// Byte-parity with the Rust SDK's `manifest` serialization (field order + skip rules).
import { expect, test } from "vitest";
import { parseLines, payload, toLine } from "../src/manifest.js";

test("a line serializes to the same bytes as the Rust SDK", () => {
  expect(
    toLine({
      name: "watch",
      triggers: [{ on: "http", route: "GET /orders/*" }],
      streaming: true,
      requires: ["streaming", "orm-subquery", "streaming"],
    }),
  ).toBe(
    '{"name":"watch","triggers":[{"on":"http","route":"GET /orders/*"}],"streaming":true,"requires":["orm-subquery","streaming"]}\n',
  );
});

test("defaults are omitted", () => {
  expect(toLine({})).toBe("{}\n");
  expect(toLine({ requires: ["run"] })).toBe('{"requires":["run"]}\n');
  expect(payload([{ requires: ["run"] }, {}])).toBe('{"requires":["run"]}\n{}\n');
  expect(toLine({ requires: [], derived: true })).toBe('{"derived":true}\n');
});

test("the handler record keeps the Rust HandlerInfo order and skip rules", () => {
  expect(
    toLine({
      name: "src/orders::create",
      triggers: [{ on: "http", route: "POST /orders" }],
      authorize: "role(staff)",
      handler: {
        fn: "src/orders::create",
        file: "src/orders.ts",
        line: 12,
        route: "/orders",
        methods: ["POST"],
        caller: "required",
      },
    }),
  ).toBe(
    '{"name":"src/orders::create","triggers":[{"on":"http","route":"POST /orders"}],"authorize":"role(staff)","handler":{"fn":"src/orders::create","file":"src/orders.ts","line":12,"route":"/orders","methods":["POST"],"caller":"required"}}\n',
  );
  expect(toLine({ handler: { fn: "a::b", http: true } })).toBe(
    '{"handler":{"fn":"a::b","line":0,"http":true}}\n',
  );
});

test("lines parse tolerantly, like the host", () => {
  expect(parseLines('{"requires":["run"]}\nnot json\n\n[1]\n{"derived":true}\n')).toEqual([
    { requires: ["run"] },
    { derived: true },
  ]);
});
