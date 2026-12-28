// Unit tests for the owner's trusted-publishing setup helper
// (`node --test scripts/configure-trusted-publishing.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { crateOrder, hasConfig } from "./configure-trusted-publishing.mjs";

test("the crate list is the justfile's crate_order", () => {
  const crates = crateOrder(readFileSync(new URL("../justfile", import.meta.url), "utf8"));
  assert.equal(crates[0], "boatramp-http");
  assert.equal(crates.at(-1), "boatramp");
  assert.ok(crates.length >= 30);
  assert.throws(() => crateOrder("nothing here"));
});

test("an existing config counts only for exactly this repo + workflow + environment", () => {
  const want = { owner: "BoatRamp", repo: "BoatRamp", workflow: "release.yml", environment: "crates-io" };
  const cfg = (o) => ({ repository_owner: "BoatRamp", repository_name: "BoatRamp", workflow_filename: "release.yml", environment: "crates-io", ...o });
  assert.equal(hasConfig([cfg()], want), true);
  assert.equal(hasConfig([cfg({ repository_owner: "boatramp" })], want), true); // GitHub owner/repo are case-insensitive
  assert.equal(hasConfig([], want), false);
  assert.equal(hasConfig([cfg({ repository_name: "Other" })], want), false);
  assert.equal(hasConfig([cfg({ workflow_filename: "ci.yml" })], want), false);
  assert.equal(hasConfig([cfg({ environment: null })], want), false); // an any-environment config is a different (wider) one
  assert.equal(hasConfig([cfg({ environment: "npm" })], want), false);
});
