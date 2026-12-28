// Unit tests for the owner's trusted-publishing setup helper
// (`node --test scripts/configure-trusted-publishing.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { classifyConfigs, crateOrder, extraProblem, isOurs, resolveOptions, trustpubOnlyProblem } from "./configure-trusted-publishing.mjs";

const want = { owner: "BoatRamp", repo: "BoatRamp", workflow: "release.yml", environment: "crates-io" };
const cfg = (o) => ({ id: 1, repository_owner: "BoatRamp", repository_name: "BoatRamp", workflow_filename: "release.yml", environment: "crates-io", ...o });

test("the crate list is the justfile's crate_order", () => {
  const crates = crateOrder(readFileSync(new URL("../justfile", import.meta.url), "utf8"));
  assert.equal(crates[0], "boatramp-http");
  assert.equal(crates.at(-1), "boatramp");
  assert.ok(crates.length >= 30);
  assert.throws(() => crateOrder("nothing here"));
});

test("an existing config counts only for exactly this repo + workflow + environment", () => {
  assert.equal(isOurs(cfg(), want), true);
  assert.equal(isOurs(cfg({ repository_owner: "boatramp" }), want), true); // GitHub owner/repo are case-insensitive
  assert.equal(isOurs(cfg({ repository_name: "Other" }), want), false);
  assert.equal(isOurs(cfg({ workflow_filename: "ci.yml" }), want), false);
  assert.equal(isOurs(cfg({ environment: null }), want), false); // any-environment is a different (wider) config
  assert.equal(isOurs(cfg({ environment: "npm" }), want), false);
});

test("every other or broader config on a crate is reported as extra (O-L2)", () => {
  const others = [cfg({ id: 2, environment: null }), cfg({ id: 3, repository_owner: "squatter" }), cfg({ id: 4, workflow_filename: "ci.yml" })];
  const { ours, extra } = classifyConfigs([cfg(), ...others], want);
  assert.deepEqual(ours.map((c) => c.id), [1]);
  assert.deepEqual(extra.map((c) => c.id), [2, 3, 4]);
  assert.deepEqual(classifyConfigs([], want), { ours: [], extra: [] });
  // Extra configs fail the run unless --allow-extra.
  assert.match(extraProblem(extra, false), /3 other trusted publisher/);
  assert.equal(extraProblem(extra, true), undefined);
  assert.equal(extraProblem([], false), undefined);
});

test("an empty environment is refused unless --any-environment (O-L2)", () => {
  assert.equal(resolveOptions([], {}).want.environment, "crates-io");
  assert.throws(() => resolveOptions([], { TRUSTPUB_ENVIRONMENT: "" }), /ANY environment/);
  assert.equal(resolveOptions(["--any-environment"], { TRUSTPUB_ENVIRONMENT: "" }).want.environment, null);
  assert.throws(() => resolveOptions(["--any-environment"], {}), /empty string/);
  assert.throws(() => resolveOptions(["--bogus"], {}), /unknown/);
  assert.throws(() => resolveOptions([], { TRUSTPUB_REPO: "a/b/c" }), /owner\/name/);
  const o = resolveOptions(["--dry-run", "--allow-extra"], {});
  assert.deepEqual([o.dryRun, o.allowExtra, o.trustpubOnly], [true, true, false]);
  assert.equal(resolveOptions(["--trustpub-only"], {}).trustpubOnly, true);
});

test("--trustpub-only applies only after a trusted release from this repo", () => {
  const ver = (trustpub_data) => ({ version: { num: "0.82.0", trustpub_data } });
  const ok = ver({ provider: "github", repository: "BoatRamp/BoatRamp", run_id: "1", sha: "a" });
  assert.equal(trustpubOnlyProblem({ configured: true, newestVersion: "0.82.0", versionJson: ok, want }), undefined);
  assert.equal(trustpubOnlyProblem({ configured: true, newestVersion: "0.82.0", versionJson: ver({ provider: "github", repository: "boatramp/boatramp" }), want }), undefined);
  for (const [why, o] of [
    ["not configured", { configured: false, versionJson: ok }],
    ["newest version published by token", { configured: true, versionJson: ver(null) }],
    ["another repository", { configured: true, versionJson: ver({ provider: "github", repository: "squatter/BoatRamp" }) }],
    ["another provider", { configured: true, versionJson: ver({ provider: "gitlab", repository: "BoatRamp/BoatRamp" }) }],
    ["version lookup failed", { configured: true, versionJson: null }],
  ]) {
    assert.notEqual(trustpubOnlyProblem({ newestVersion: "0.82.0", want, ...o }), undefined, why);
  }
});

test("--trustpub-only requires our config to be the only one, and matches workflow/environment when recorded (L1)", () => {
  assert.throws(() => resolveOptions(["--trustpub-only", "--allow-extra"], {}), /only trusted publisher/);
  const tp = (o) => ({ version: { trustpub_data: { provider: "github", repository: "BoatRamp/BoatRamp", run_id: "1", sha: "a", ...o } } });
  const gate = (o) => trustpubOnlyProblem({ configured: true, newestVersion: "0.82.0", want, versionJson: tp(), ...o });
  assert.equal(gate(), undefined);
  assert.match(gate({ extraCount: 1 }), /only one/);
  // Fields crates.io does not record today are checked if it ever does.
  assert.equal(gate({ versionJson: tp({ workflow_filename: "release.yml", environment: "crates-io" }) }), undefined);
  assert.match(gate({ versionJson: tp({ workflow_filename: "evil.yml" }) }), /workflow evil\.yml/);
  assert.match(gate({ versionJson: tp({ environment: "other" }) }), /environment other/);
  assert.match(gate({ versionJson: tp({ environment: null }) }), /environment \(none\)/);
});
