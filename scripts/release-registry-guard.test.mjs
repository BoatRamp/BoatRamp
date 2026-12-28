// Unit tests for the release registry guard's decisions (`node --test scripts/release-registry-guard.test.mjs`).
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  DEFAULT_NPM_PUBLISHERS,
  DEFAULT_PROVENANCE,
  GITHUB_OIDC_ISSUER,
  signingIdentity,
  decideCrate,
  decideNpm,
  integrityHex,
  npmIntegrity,
  provenanceProblem,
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
  assert.match(d.reason, /foreign owner/);
  // Even when the squatter has not published this version yet: the name is not ours.
  assert.equal(crate({ ownersStatus: 200, ownersJson: theirs, versionStatus: 404 }).action, "fail");
});

test("a crate with ANY owner outside the release set FAILS, even co-owned and identical", () => {
  // The review's L5: a foreign co-owner could have published the very version we would skip.
  const coOwned = { users: [{ login: "giacomocariello" }, { login: "other" }] };
  for (const versionJson of [published("other", sum), published("giacomocariello", sum)]) {
    const d = crate({ ownersStatus: 200, ownersJson: coOwned, versionStatus: 200, versionJson });
    assert.equal(d.action, "fail");
    assert.match(d.reason, /outside the release set/);
  }
  assert.equal(crate({ ownersStatus: 200, ownersJson: coOwned, versionStatus: 404 }).action, "fail");
  assert.equal(crate({ ownersStatus: 200, ownersJson: { users: [] }, versionStatus: 404 }).action, "fail");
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

const npmExpected = ["giacomocariello"];
const tgz = Buffer.from("the packed tarball");
const integrity = npmIntegrity(tgz);
const packument = (by, integ, maint = ["giacomocariello"]) => ({
  maintainers: maint.map((name) => ({ name, email: `${name}@example.test` })),
  versions: { "0.78.0": { _npmUser: { name: by }, dist: { integrity: integ } } },
});
/** An npm attestations response carrying a SLSA v1 provenance with these facts. */
const attestations = ({
  name = "pkg:npm/@boatramp/sdk@0.78.0",
  digest = integrityHex(integrity),
  repository = "https://github.com/BoatRamp/BoatRamp",
  path = ".github/workflows/release.yml",
  ref = "refs/tags/v0.78.0",
  predicateType = "https://slsa.dev/provenance/v1",
} = {}) => ({
  attestations: [
    {
      predicateType,
      bundle: {
        dsseEnvelope: {
          payload: Buffer.from(
            JSON.stringify({
              subject: [{ name, digest: { sha512: digest } }],
              predicate: { buildDefinition: { externalParameters: { workflow: { repository, path, ref } } } },
            }),
          ).toString("base64"),
        },
      },
    },
  ],
});
/** A stand-in for sigstore-js `verify`: accepts exactly the policy it was built for (the real
 * verifier is exercised end to end by `verify-selftest` in CI). Records every policy it saw. */
const policies = [];
const verifierFor = (identity) => async (_bundle, policy) => {
  policies.push(policy);
  if (policy.certificateIdentityURI !== identity || policy.certificateIssuer !== GITHUB_OIDC_ISSUER) {
    throw Object.assign(new Error("untrusted signer"), { code: "UNTRUSTED_SIGNER_ERROR" });
  }
};
const OUR_IDENTITY = "https://github.com/BoatRamp/BoatRamp/.github/workflows/release.yml@refs/tags/v0.78.0";
const npm = (o) =>
  decideNpm({
    name: "@boatramp/sdk",
    version: "0.78.0",
    expected: npmExpected,
    localIntegrity: integrity,
    attestationsJson: attestations(),
    verifyBundle: verifierFor(OUR_IDENTITY),
    ...o,
  });

test("npm: unclaimed or a new version publishes; our identical, release-provenanced tarball skips", async () => {
  assert.equal((await npm({ status: 404 })).action, "publish");
  assert.equal((await npm({ status: 200, packument: { maintainers: [{ name: "giacomocariello" }], versions: {} } })).action, "publish");
  assert.equal((await npm({ status: 200, packument: packument("giacomocariello", integrity) })).action, "skip");
  // The publisher NAME is irrelevant (Trusted Publishing publishes as "GitHub Actions"): the
  // provenance is what proves the build.
  assert.equal((await npm({ status: 200, packument: packument("GitHub Actions", integrity) })).action, "skip");
  // The URL-encoded purl form is the same package.
  assert.equal((await npm({ status: 200, packument: packument("x", integrity), attestationsJson: attestations({ name: "pkg:npm/%40boatramp/sdk@0.78.0" }) })).action, "skip");
});

test("npm: the provenance must be this repo's release workflow, on a tag, for these bytes (L5)", async () => {
  const ourPackument = packument("giacomocariello", integrity);
  for (const [why, att] of [
    ["no attestation", { attestations: [] }],
    ["only the publish attestation", attestations({ predicateType: "https://github.com/npm/attestation/tree/main/specs/publish/v0.1" })],
    ["another repository", attestations({ repository: "https://github.com/squatter/BoatRamp" })],
    ["another workflow", attestations({ path: ".github/workflows/evil.yml" })],
    ["a branch, not a tag", attestations({ ref: "refs/heads/main" })],
    ["another tag", attestations({ ref: "refs/tags/v0.77.0" })],
    ["a tag with a suffix (anchored)", attestations({ ref: "refs/tags/v0.78.0-evil" })],
    ["other bytes", attestations({ digest: "00" })],
    ["another package", attestations({ name: "pkg:npm/@boatramp/evil@0.78.0" })],
  ]) {
    const d = await npm({ status: 200, packument: ourPackument, attestationsJson: att });
    assert.equal(d.action, "fail", why);
  }
  assert.equal(
    await provenanceProblem({
      attestationsJson: attestations(),
      name: "@boatramp/sdk",
      version: "0.78.0",
      sha512Hex: integrityHex(integrity),
      expected: DEFAULT_PROVENANCE,
      verifyBundle: verifierFor(OUR_IDENTITY),
    }),
    undefined,
  );
});

test("npm: the bundle signature is verified locally, pinned to the version's own tag (L3)", async () => {
  policies.length = 0;
  const ours = packument("giacomocariello", integrity);
  assert.equal((await npm({ status: 200, packument: ours })).action, "skip");
  assert.deepEqual(policies.at(-1), { certificateIdentityURI: OUR_IDENTITY, certificateIssuer: GITHUB_OIDC_ISSUER });
  assert.equal(signingIdentity(DEFAULT_PROVENANCE, "0.78.0"), OUR_IDENTITY);
  // A signature that does not verify (wrong signer, forged statement) fails, whatever the
  // statement claims.
  for (const verifyBundle of [verifierFor("https://github.com/squatter/x/.github/workflows/release.yml@refs/tags/v0.78.0"), async () => {
    throw new Error("bad signature");
  }]) {
    const d = await npm({ status: 200, packument: ours, verifyBundle });
    assert.equal(d.action, "fail");
    assert.match(d.reason, /does not verify/);
  }
});

test("npm: a squatted package or a foreign/different version FAILS", async () => {
  assert.equal((await npm({ status: 200, packument: packument("squatter", integrity, ["squatter"]) })).action, "fail");
  assert.equal((await npm({ status: 200, packument: packument("giacomocariello", integrity, ["giacomocariello", "squatter"]) })).action, "fail");
  const d = await npm({ status: 200, packument: packument("giacomocariello", npmIntegrity(Buffer.from("x"))) });
  assert.equal(d.action, "fail");
  assert.match(d.reason, /integrity/);
  assert.equal((await npm({ status: 500 })).action, "fail");
});

test("npm preflight checks every package the scope search lists", () => {
  const search = { objects: [{ package: { name: "@boatramp/evil" } }, { package: { name: "@other/x" } }] };
  assert.deepEqual(scopePackages("@boatramp", ["@boatramp/sdk"], search), ["@boatramp/evil", "@boatramp/sdk"]);
  assert.equal(preflightNpm({ name: "@boatramp/sdk", status: 404, expected: npmExpected }).action, "ok");
  assert.equal(preflightNpm({ name: "@boatramp/evil", status: 200, packument: packument("squatter", integrity, ["squatter"]), expected: npmExpected }).action, "fail");
});

test("the default npm identities accept the published maintainer and still refuse any other", () => {
  // @boatramp/sdk is maintained by the owner's `boatramp` npm account (it published 0.80.0).
  const real = packument("boatramp", integrity, ["boatramp"]);
  assert.equal(preflightNpm({ name: "@boatramp/sdk", status: 200, packument: real, expected: DEFAULT_NPM_PUBLISHERS }).action, "ok");
  const coMaintained = packument("boatramp", integrity, ["boatramp", "someone-else"]);
  assert.equal(preflightNpm({ name: "@boatramp/sdk", status: 200, packument: coMaintained, expected: DEFAULT_NPM_PUBLISHERS }).action, "fail");
});
