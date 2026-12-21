// Unit tests for the release registry guard's decisions (`node --test scripts/release-registry-guard.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  decideCrate,
  decideNpm,
  npmIntegrity,
  preflightCrate,
  preflightNpm,
  scopePackages,
  sha256Hex,
} from "./release-registry-guard.mjs";

const expected = ["giacomocariello"];
const ours = { users: [{ login: "giacomocariello" }] };
const theirs = { users: [{ login: "squatter" }] };
const crateBytes = Buffer.from("the packaged crate");
const sum = sha256Hex(crateBytes);
const published = (login, checksum) => ({ version: { checksum, published_by: login ? { login } : null } });

const crate = (o) =>
  decideCrate({ name: "boatramp-sdk", version: "0.78.0", expected, localSha256: sum, ...o });

test("a brand-new crate name is published (claimed by this release)", () => {
  assert.equal(crate({ ownersStatus: 404, versionStatus: 404 }).action, "publish");
});

test("a new version of our crate is published", () => {
  assert.equal(crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 404 }).action, "publish");
});

test("our identical version is skipped (idempotent re-run)", () => {
  const d = crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 200, versionJson: published("giacomocariello", sum) });
  assert.equal(d.action, "skip");
  // Checksums compare case-insensitively (hex).
  const up = crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 200, versionJson: published("giacomocariello", sum.toUpperCase()) });
  assert.equal(up.action, "skip");
});

test("a squatted crate name FAILS, never skips (dependency confusion)", () => {
  const d = crate({ ownersStatus: 200, ownersJson: theirs, versionStatus: 200, versionJson: published("squatter", sum) });
  assert.equal(d.action, "fail");
  assert.match(d.reason, /foreign crate/);
  // Even when the squatter has not published this version yet: the name is not ours.
  assert.equal(crate({ ownersStatus: 200, ownersJson: theirs, versionStatus: 404 }).action, "fail");
});

test("an existing version published by someone else FAILS even if we co-own the crate", () => {
  const coOwned = { users: [{ login: "giacomocariello" }, { login: "other" }] };
  const d = crate({ ownersStatus: 200, ownersJson: coOwned, versionStatus: 200, versionJson: published("other", sum) });
  assert.equal(d.action, "fail");
  assert.equal(crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 200, versionJson: published(null, sum) }).action, "fail");
});

test("an existing version whose bytes differ from the local package FAILS", () => {
  const d = crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 200, versionJson: published("giacomocariello", sha256Hex(Buffer.from("other"))) });
  assert.equal(d.action, "fail");
  assert.match(d.reason, /checksum/);
  // No local package to compare = no skip.
  assert.equal(crate({ localSha256: undefined, ownersStatus: 200, ownersJson: ours, versionStatus: 200, versionJson: published("giacomocariello", sum) }).action, "fail");
});

test("registry errors FAIL (no decision on a 5xx / rate limit)", () => {
  assert.equal(crate({ ownersStatus: 503, versionStatus: 404 }).action, "fail");
  assert.equal(crate({ ownersStatus: 200, ownersJson: ours, versionStatus: 429 }).action, "fail");
  // A version that exists on a name with no owners record is not provably ours.
  assert.equal(crate({ ownersStatus: 404, versionStatus: 200, versionJson: published("giacomocariello", sum) }).action, "fail");
});

test("crate preflight: free or ours is ok, foreign or erroring fails", () => {
  assert.equal(preflightCrate({ name: "boatramp-sdk-build", ownersStatus: 404, expected }).action, "ok");
  assert.equal(preflightCrate({ name: "boatramp", ownersStatus: 200, ownersJson: ours, expected }).action, "ok");
  assert.equal(preflightCrate({ name: "boatramp-sdk", ownersStatus: 200, ownersJson: theirs, expected }).action, "fail");
  assert.equal(preflightCrate({ name: "boatramp-sdk", ownersStatus: 500, expected }).action, "fail");
});

const npmExpected = ["giacomocariello", "GitHub Actions"];
const tgz = Buffer.from("the packed tarball");
const integrity = npmIntegrity(tgz);
const packument = (by, integ, maint = ["giacomocariello"]) => ({
  maintainers: maint.map((name) => ({ name, email: `${name}@example.test` })),
  versions: { "0.78.0": { _npmUser: { name: by }, dist: { integrity: integ } } },
});
const npm = (o) => decideNpm({ name: "@boatramp/sdk", version: "0.78.0", expected: npmExpected, localIntegrity: integrity, ...o });

test("npm: unclaimed or a new version publishes; our identical tarball skips", () => {
  assert.equal(npm({ status: 404 }).action, "publish");
  assert.equal(npm({ status: 200, packument: { maintainers: [{ name: "giacomocariello" }], versions: {} } }).action, "publish");
  assert.equal(npm({ status: 200, packument: packument("giacomocariello", integrity) }).action, "skip");
  // Trusted Publishing publishes as "GitHub Actions".
  assert.equal(npm({ status: 200, packument: packument("GitHub Actions", integrity) }).action, "skip");
});

test("npm: a squatted package or a foreign/different version FAILS", () => {
  assert.equal(npm({ status: 200, packument: packument("squatter", integrity, ["squatter"]) }).action, "fail");
  assert.equal(npm({ status: 200, packument: packument("squatter", integrity) }).action, "fail");
  assert.equal(npm({ status: 200, packument: packument("giacomocariello", integrity, ["giacomocariello", "squatter"]) }).action, "fail");
  const d = npm({ status: 200, packument: packument("giacomocariello", npmIntegrity(Buffer.from("x"))) });
  assert.equal(d.action, "fail");
  assert.match(d.reason, /integrity/);
  assert.equal(npm({ status: 500 }).action, "fail");
});

test("npm preflight checks every package the scope search lists", () => {
  const search = { objects: [{ package: { name: "@boatramp/evil" } }, { package: { name: "@other/x" } }] };
  assert.deepEqual(scopePackages("@boatramp", ["@boatramp/sdk"], search), ["@boatramp/evil", "@boatramp/sdk"]);
  assert.equal(preflightNpm({ name: "@boatramp/sdk", status: 404, expected: npmExpected }).action, "ok");
  assert.equal(preflightNpm({ name: "@boatramp/evil", status: 200, packument: packument("squatter", integrity, ["squatter"]), expected: npmExpected }).action, "fail");
});
