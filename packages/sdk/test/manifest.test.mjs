// Byte-parity with the Rust SDK's `manifest::tests::a_line_serializes_compactly_and_round_trips`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { toLine, payload } from "../dist/manifest.js";

test("a line serializes to the same bytes as the Rust SDK", () => {
  const line = toLine({
    name: "watch",
    triggers: [{ on: "http", route: "GET /orders/*" }],
    streaming: true,
    requires: ["streaming", "orm-subquery", "streaming"],
  });
  assert.equal(
    line,
    '{"name":"watch","triggers":[{"on":"http","route":"GET /orders/*"}],"streaming":true,"requires":["orm-subquery","streaming"]}\n',
  );
});

test("defaults are omitted", () => {
  assert.equal(toLine({}), "{}\n");
  assert.equal(toLine({ requires: ["run"] }), '{"requires":["run"]}\n');
  assert.equal(payload([{ requires: ["run"] }, {}]), '{"requires":["run"]}\n{}\n');
});
