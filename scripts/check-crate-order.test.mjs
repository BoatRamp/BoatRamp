// Unit tests for the static publish-order gate (`node --test scripts/check-crate-order.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkCrateOrder, parseCrateOrder } from "./check-crate-order.mjs";

// A small workspace shaped like the real one (`publish: null` = publishable; `[]` = publish = false).
const pkg = (name, deps = [], publish = null) => ({
  name,
  publish,
  dependencies: deps.map(([d, kind = null]) => ({ name: d, kind, path: `/ws/crates/${d}` })),
});
const ws = [
  pkg("types"),
  pkg("frame"),
  pkg("macros"),
  pkg("sdk", [["macros"], ["frame"], ["types", "dev"]]),
  pkg("core", [["types"], ["codegen", "build"]]),
  pkg("codegen"),
  pkg("server", [["core"], ["sdk", "dev"]]),
  pkg("xtask", [["server"]], []),
];
const good = ["types", "frame", "macros", "sdk", "codegen", "core", "server"];

test("a complete, dependency-ordered crate_order passes", () => {
  assert.deepEqual(checkCrateOrder(ws, good), []);
});

test("a planted misorder fails (c): a crate before its normal or build dependency", () => {
  const swapped = ["types", "frame", "sdk", "macros", "codegen", "core", "server"];
  assert.deepEqual(checkCrateOrder(ws, swapped), ["(c) sdk is published before its normal dependency macros"]);
  const build = ["types", "frame", "macros", "sdk", "core", "codegen", "server"];
  assert.deepEqual(checkCrateOrder(ws, build), ["(c) core is published before its build dependency codegen"]);
});

test("dev-dependencies are ignored, as cargo publish strips them", () => {
  // `server` dev-depends on `sdk` and `sdk` dev-depends on `types`: either order is fine.
  const devLate = ["frame", "macros", "sdk", "types", "codegen", "core", "server"];
  assert.deepEqual(checkCrateOrder(ws, devLate), []);
});

test("(a) a publishable crate missing from crate_order fails", () => {
  const missing = good.filter((c) => c !== "frame");
  const p = checkCrateOrder(ws, missing);
  assert.ok(p.some((x) => x.startsWith("(a) frame is publishable but missing")), p.join("\n"));
});

test("(b) a non-workspace, publish = false or duplicate entry fails", () => {
  assert.ok(checkCrateOrder(ws, [...good, "ghost"]).some((x) => x.startsWith("(b) crate_order lists ghost")));
  assert.ok(checkCrateOrder(ws, [...good, "xtask"]).some((x) => x.includes("xtask, which is publish = false")));
  assert.ok(checkCrateOrder(ws, ["types", ...good]).some((x) => x.includes("types is listed twice")));
});

test("depending on an unpublishable workspace crate fails", () => {
  const leaky = [...ws.filter((p) => p.name !== "server"), pkg("server", [["core"], ["xtask"]])];
  assert.ok(checkCrateOrder(leaky, good).some((x) => x.includes("depends on xtask, which is publish = false")));
});

test("crate_order is parsed from the justfile line", () => {
  assert.deepEqual(parseCrateOrder('x := "1"\ncrate_order := "a b  c"\n'), ["a", "b", "c"]);
  assert.throws(() => parseCrateOrder("nothing here"));
});
