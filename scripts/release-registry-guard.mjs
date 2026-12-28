#!/usr/bin/env node
// Release registry guard: decides, for every package the release publishes, whether to PUBLISH,
// SKIP (an idempotent re-run after a partial release) or FAIL — and never skips a version that is
// not provably OURS.
//
// Why: `just publish` and the release `npm` job used to skip any version already on the registry.
// The SDK names (`boatramp-sdk`, `boatramp-sdk-macros`, `boatramp-sdk-build`, `@boatramp/sdk`) are
// claimed only at the SDK release, so a squatter who pre-published the next version would have been
// silently skipped — and `boatramp` would then link THEIR crate (dependency confusion). A version
// already on the registry is skipped only when BOTH hold:
//   - it is provably the release's (crates.io: EVERY owner of the crate is a release identity and
//     the version's `published_by` is one; npm: every maintainer is a release identity AND the
//     version's SLSA provenance names this repository's release workflow on a `v*` tag, for exactly
//     these bytes — npm verifies the sigstore bundle when it accepts a `--provenance` publish),
//   - its bytes equal the locally packaged artifact (crates.io `checksum` = sha256 of the local
//     `.crate`; npm `dist.integrity` = sha512 of the local tarball) — packaging is reproducible
//     from the tag (verified: `cargo package` of v0.77.3 reproduces the published checksums).
// Anything else FAILS loudly. A name that does not exist yet (404) is fine: this publish claims it.
//
// The decision functions are pure (unit-tested in release-registry-guard.test.mjs, `node --test`);
// the CLI below only fetches and prints the decision. No dependencies (Node >= 18: global fetch).
//
//   node scripts/release-registry-guard.mjs crate <name> <version> <local .crate>   -> publish|skip
//   node scripts/release-registry-guard.mjs npm <package> <version> <local .tgz>    -> publish|skip
//   node scripts/release-registry-guard.mjs preflight-crates <name>...              -> ok
//   node scripts/release-registry-guard.mjs preflight-npm <scope> <package>...      -> ok
//   node scripts/release-registry-guard.mjs verify-selftest                         -> ok
// The npm paths verify provenance with sigstore-js: `npm ci --prefix scripts/release-guard` first.
// Exit 0 with the decision on stdout; exit 1 with the reason on stderr on FAIL.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { pathToFileURL } from "node:url";

/** The release identities. crates.io: the accounts allowed to OWN a boatramp crate (every owner
 * must be one). npm: the accounts allowed to MAINTAIN `@boatramp/*` (every maintainer must be one);
 * who built a version is proven by its provenance, not an account name. Override
 * (comma-separated) with BOATRAMP_CRATES_OWNERS / BOATRAMP_NPM_PUBLISHERS. */
export const DEFAULT_CRATES_OWNERS = ["giacomocariello"];
// `boatramp` (staff@boatramp.cloud) is the owner's npm publishing account: it published
// @boatramp/sdk 0.80.0 and is the package's maintainer (confirmed by the owner, 2026-12-28).
export const DEFAULT_NPM_PUBLISHERS = ["giacomocariello", "boatramp"];

const ok = (action, reason) => ({ action, reason });
const fail = (reason) => ({ action: "fail", reason });

/** Logins of a crates.io `/owners` response (users and teams). */
export function ownerLogins(ownersJson) {
  return (ownersJson?.users ?? []).map((u) => u.login).filter(Boolean);
}

/** Is the crate name ours (or free)? `ownersStatus` is the HTTP status of `/crates/<c>/owners`. */
export function preflightCrate({ name, ownersStatus, ownersJson, expected }) {
  if (ownersStatus === 404) return ok("ok", `${name}: not on crates.io yet (claimed by this publish)`);
  if (ownersStatus !== 200) return fail(`${name}: crates.io owners lookup returned HTTP ${ownersStatus}`);
  const logins = ownerLogins(ownersJson);
  // EVERY owner must be a release identity: a co-owner outside the set could publish the version
  // this release would then skip.
  const foreign = logins.filter((l) => !expected.includes(l));
  if (logins.length === 0 || foreign.length > 0) {
    return fail(`${name}: crates.io owners [${logins.join(", ")}] include accounts outside the release set [${expected.join(", ")}] — refusing (a foreign owner can publish this name)`);
  }
  return ok("ok", `${name}: owned by ${logins.join(", ")}`);
}

/** The crates.io decision for `name@version`, given the owners lookup, the version lookup
 * (`/crates/<c>/<v>`) and the sha256 (hex) of the locally packaged `.crate`. */
export function decideCrate({ name, version, ownersStatus, ownersJson, versionStatus, versionJson, localSha256, expected, trustpubRepo = DEFAULT_TRUSTPUB_REPO }) {
  const owner = preflightCrate({ name, ownersStatus, ownersJson, expected });
  if (owner.action === "fail") return owner;
  if (versionStatus === 404) return ok("publish", `${name}@${version}: not published yet`);
  if (versionStatus !== 200) return fail(`${name}@${version}: crates.io version lookup returned HTTP ${versionStatus}`);
  if (ownersStatus === 404) {
    return fail(`${name}@${version}: the version exists but the crate has no owners record — refusing to skip`);
  }
  const v = versionJson?.version ?? {};
  const by = v.published_by?.login;
  // A Trusted Publishing upload has no user (`published_by` is null) and records the workflow that
  // published it: accept exactly a GitHub publish from this repository (only the crate's owners —
  // all release identities, checked above — can configure a trusted publisher for it).
  const tp = v.trustpub_data;
  const viaTrustedPublishing = !by && tp?.provider === "github" && tp?.repository === trustpubRepo;
  if (!viaTrustedPublishing && (!by || !expected.includes(by))) {
    const who = by ?? (tp ? `trusted publishing (${tp.provider ?? "?"} ${tp.repository ?? tp.project_path ?? "?"})` : "unknown");
    return fail(`${name}@${version}: already on crates.io but published by '${who}', not the release owner or this repository's trusted publisher — refusing to skip`);
  }
  if (!localSha256 || typeof v.checksum !== "string" || v.checksum.toLowerCase() !== localSha256.toLowerCase()) {
    return fail(`${name}@${version}: already on crates.io with checksum ${v.checksum ?? "none"}, but the local package is ${localSha256 ?? "missing"} — refusing to skip`);
  }
  return ok("skip", `${name}@${version}: already published by ${by ?? `${trustpubRepo} (trusted publishing)`} with the identical package`);
}

/** The GitHub repository (`owner/name`) whose crates.io Trusted Publishing uploads are ours.
 * Override with BOATRAMP_TRUSTPUB_REPO. */
export const DEFAULT_TRUSTPUB_REPO = "BoatRamp/BoatRamp";

/** Trusted Publishing cannot create a crate (crates.io requires the first upload to use an API
 * token): a crate the release would publish that is not on crates.io yet must fail BEFORE the
 * OIDC publish starts, naming the one-time bootstrap step. */
export function requireExistingCrate({ name, ownersStatus }) {
  if (ownersStatus === 404) {
    return fail(`${name}: not on crates.io yet — Trusted Publishing cannot create a crate. Publish its first version once with an owner token, then add its trusted publisher (scripts/configure-trusted-publishing.mjs)`);
  }
  return ok("ok", `${name}: exists`);
}

/** Maintainer names of an npm packument / version manifest. */
function maintainerNames(m) {
  return (m?.maintainers ?? []).map((x) => (typeof x === "string" ? x.split(" <")[0] : x?.name)).filter(Boolean);
}

/** Is the npm package ours (or free)? `packument` is `GET /<pkg>` (status `status`): every
 * maintainer is a release identity (account-level control of the name). Who BUILT each version is
 * proven by its provenance ([`provenanceOk`]), not by the `_npmUser` name. */
export function preflightNpm({ name, status, packument, expected }) {
  if (status === 404) return ok("ok", `${name}: not on npm yet (claimed by this publish)`);
  if (status !== 200) return fail(`${name}: npm lookup returned HTTP ${status}`);
  const maint = maintainerNames(packument);
  const foreignMaint = maint.filter((n) => !expected.includes(n));
  if (maint.length === 0 || foreignMaint.length > 0) {
    return fail(`${name}: npm maintainers [${maint.join(", ")}] include accounts outside the release identities [${expected.join(", ")}]`);
  }
  // A dist-tag on npm's staged-publishing placeholder (O-L4) makes `npm install` (or `@tag`) resolve
  // to the stub: refuse the release until a maintainer moves the tag to a real version.
  const stagedTags = Object.entries(packument?.["dist-tags"] ?? {})
    .filter(([, v]) => v === "0.0.0-stage")
    .map(([t]) => t);
  if (stagedTags.length > 0) {
    return fail(`${name}: dist-tag(s) [${stagedTags.join(", ")}] point to the staged-publishing placeholder 0.0.0-stage — move them to a real version (npm dist-tag add ${name}@<version> <tag>)`);
  }
  return ok("ok", `${name}: maintained by ${maint.join(", ")}`);
}

/** Non-fatal observations on a publish environment that passes [`environmentProblem`]: an
 * environment whose admins can bypass its protection rules (`can_admins_bypass`, GitHub's default)
 * lets a repository admin deploy without the reviewer. Accepted (docs/RELEASING.md step 0): the
 * sole admin IS the reviewer, and the tag rule still applies. */
export function environmentNotes({ name, env }) {
  return env?.can_admins_bypass === false ? [] : [`admins can bypass the reviewer on ${name}`];
}

/** Why the GitHub deployment environment `name` does not protect a registry publish (`undefined`
 * when it does): it must exist, require at least one reviewer, and deploy ONLY from refs matching
 * the `v*` TAG pattern (custom deployment policies, not "protected branches", every policy a
 * `v*` tag rule). `env` is `GET /repos/{repo}/environments/{name}`; `policies` is
 * `GET …/deployment-branch-policies` (`branch_policies`). */
export function environmentProblem({ name, envStatus, env, policiesStatus, policies }) {
  if (envStatus === 404) return `environment '${name}' does not exist`;
  if (envStatus !== 200) return `environment '${name}' lookup returned HTTP ${envStatus}`;
  // `prevent_self_review` is deliberately NOT required: the release has a single owner, who both
  // pushes the tag and is the required reviewer, so self-review must stay allowed.
  const rules = env?.protection_rules ?? [];
  const reviewers = rules.filter((r) => r?.type === "required_reviewers").flatMap((r) => r?.reviewers ?? []);
  if (reviewers.length === 0) return `environment '${name}' has no required reviewers`;
  const dbp = env?.deployment_branch_policy;
  if (!dbp || dbp.custom_branch_policies !== true || dbp.protected_branches !== false) {
    return `environment '${name}' does not restrict deployments to selected refs (set Deployment branches and tags → Selected, with the tag rule v*)`;
  }
  if (policiesStatus !== 200) return `environment '${name}' deployment policies lookup returned HTTP ${policiesStatus}`;
  const list = policies?.branch_policies ?? [];
  if (list.length === 0) return `environment '${name}' has no deployment ref rule (add the tag rule v*)`;
  const bad = list.filter((p) => !(p?.type === "tag" && p?.name === "v*"));
  if (bad.length > 0) {
    return `environment '${name}' also deploys from [${bad.map((p) => `${p?.type ?? "branch"}:${p?.name}`).join(", ")}] — only the tag rule v* is allowed`;
  }
  return undefined;
}

/** The release provenance a published `@boatramp/*` version must carry: built by THIS repository's
 * release workflow on the version's own `vX.Y.Z` tag. Override with BOATRAMP_PROVENANCE_REPO /
 * _WORKFLOW. */
export const DEFAULT_PROVENANCE = {
  repository: "https://github.com/BoatRamp/BoatRamp",
  workflow: ".github/workflows/release.yml",
};

/** The Fulcio certificate issuer of a GitHub Actions OIDC identity. */
export const GITHUB_OIDC_ISSUER = "https://token.actions.githubusercontent.com";

/** The exact signing identity a version's provenance must carry: the release workflow of the
 * repository, run on the version's own tag (`…/release.yml@refs/tags/v<version>`). */
export function signingIdentity(provenance, version) {
  return `${provenance.repository}/${provenance.workflow}@refs/tags/v${version}`;
}

/** sha512 hex of an npm `sha512-<base64>` integrity string (`undefined` if it is not one). */
export function integrityHex(integrity) {
  if (typeof integrity !== "string" || !integrity.startsWith("sha512-")) return undefined;
  return Buffer.from(integrity.slice("sha512-".length), "base64").toString("hex");
}

/**
 * Why `attestationsJson` (`GET /-/npm/v1/attestations/<pkg>@<version>`) is NOT a valid release
 * provenance for exactly `name@version` with tarball digest `sha512Hex` (`undefined` when it is):
 *
 * 1. the SLSA v1 sigstore bundle is verified LOCALLY by `verifyBundle(bundle, policy)` (sigstore-js
 *    `verify`: the Fulcio certificate chain + Rekor inclusion against the public-good trust root,
 *    with the certificate identity pinned to [`signingIdentity`] — this repository's release
 *    workflow on the version's own tag — and the GitHub OIDC issuer). Registry acceptance is NOT
 *    trusted;
 * 2. the statement is read from that SAME verified bundle: its subject must be this package and
 *    version with exactly these bytes, and its build parameters this repository + workflow on
 *    exactly `refs/tags/v<version>` (anchored).
 */
export async function provenanceProblem({ attestationsJson, name, version, sha512Hex, expected, verifyBundle }) {
  const slsa = (attestationsJson?.attestations ?? []).find((a) => a?.predicateType === "https://slsa.dev/provenance/v1");
  if (!slsa?.bundle) return "no SLSA provenance attestation";
  const identity = signingIdentity(expected, version);
  try {
    await verifyBundle(slsa.bundle, { certificateIdentityURI: identity, certificateIssuer: GITHUB_OIDC_ISSUER });
  } catch (e) {
    return `its provenance signature does not verify for ${identity} (${e?.code ?? e?.message ?? e})`;
  }
  let statement;
  try {
    statement = JSON.parse(Buffer.from(slsa.bundle.dsseEnvelope?.payload ?? "", "base64").toString("utf8"));
  } catch {
    return "an unreadable provenance statement";
  }
  const purls = [`pkg:npm/${name}@${version}`, `pkg:npm/${name.replace("@", "%40")}@${version}`];
  const subject = (statement?.subject ?? []).find((s) => purls.includes(s?.name));
  if (!subject) return `the provenance is for another package (${(statement?.subject ?? []).map((s) => s?.name).join(", ")})`;
  if (!sha512Hex || subject.digest?.sha512 !== sha512Hex) return "the provenance attests different tarball bytes";
  const wf = statement?.predicate?.buildDefinition?.externalParameters?.workflow ?? {};
  if (wf.repository !== expected.repository) {
    return `built by ${wf.repository ?? "an unknown repository"}, not ${expected.repository}`;
  }
  if (wf.path !== expected.workflow) return `built by workflow ${wf.path ?? "unknown"}, not ${expected.workflow}`;
  const tag = `refs/tags/v${version}`;
  if (!/^refs\/tags\/v\d+\.\d+\.\d+$/.test(String(wf.ref ?? "")) || wf.ref !== tag) {
    return `built from ${wf.ref ?? "an unknown ref"}, not ${tag}`;
  }
  return undefined;
}

/** A version published through npm Trusted Publishing records the provider on `_npmUser`
 * (`{ name: "GitHub Actions", trustedPublisher: { id: "github", … } }`). Ours publish only from
 * GitHub Actions, and the provenance (checked separately) pins the repository, workflow and tag —
 * so any other provider is refused outright. A token publish (no `trustedPublisher`) is judged by
 * its provenance alone. Returns the problem, or `undefined`. */
export function trustedPublisherProblem(manifest) {
  const tp = manifest?._npmUser?.trustedPublisher;
  if (tp === undefined) return undefined;
  if (tp?.id !== "github") return `it was published by a '${tp?.id ?? "unknown"}' trusted publisher, not GitHub Actions`;
  return undefined;
}

/** npm's staged-publishing placeholder: `npm stage publish` of a package publishes this stub
 * version publicly while the real version awaits approval
 * (https://docs.npmjs.com/staged-publishing). It carries no provenance, so the provenance sweep
 * would otherwise refuse it. */
export const STAGE_PLACEHOLDER_VERSION = "0.0.0-stage";
export const STAGE_PLACEHOLDER_DESCRIPTION = "Temporary package placeholder for staged publishing";
/** The only manifest keys the placeholder carries (observed on real placeholders), plus npm's
 * own bookkeeping fields. Anything else (scripts, bin, main, exports, dependencies…) refuses. */
const STAGE_PLACEHOLDER_KEYS = new Set([
  "name", "version", "_id", "stub", "maintainers", "dist", "_npmUser", "description", "directories",
  "_nodeVersion", "_npmVersion", "_npmOperationalInternal", "_hasShrinkwrap",
]);

/** Why `manifest` (a packument `versions[v]` entry) is NOT npm's benign staged-publishing
 * placeholder of OUR package `name` (`undefined` when it is). Narrow by design: the exact version,
 * `stub: true`, the exact description, no manifest keys beyond the placeholder's, a two-file
 * tarball of a few hundred bytes, and — when a publisher is recorded — one of our identities or a
 * GitHub trusted publisher. The caller has already established the package is ours (every
 * maintainer is a release identity); the tarball itself is checked by
 * [`stagePlaceholderTarballProblem`]. */
export function stagePlaceholderProblem({ name, version, manifest, expected }) {
  if (version !== STAGE_PLACEHOLDER_VERSION) return "not the staged-publishing placeholder version";
  const m = manifest ?? {};
  if (m.name !== name || m.version !== version) return "a placeholder manifest for another package or version";
  if (m.stub !== true) return "not marked as a stub";
  if (m.description !== STAGE_PLACEHOLDER_DESCRIPTION) return "not npm's placeholder description";
  const extra = Object.keys(m).filter((k) => !STAGE_PLACEHOLDER_KEYS.has(k));
  if (extra.length > 0) return `placeholder carries unexpected fields [${extra.join(", ")}]`;
  if (m.directories && Object.keys(m.directories).length > 0) return "placeholder declares directories";
  if (m._hasShrinkwrap === true) return "placeholder declares a shrinkwrap";
  const fileCount = m.dist?.fileCount;
  const size = m.dist?.unpackedSize;
  if (!(Number.isInteger(fileCount) && fileCount >= 1 && fileCount <= 2) || !(Number.isInteger(size) && size <= 4096)) {
    return `placeholder tarball is not a tiny stub (${fileCount ?? "?"} files, ${size ?? "?"} bytes)`;
  }
  const by = m._npmUser;
  if (by && !expected.includes(by.name) && by.trustedPublisher?.id !== "github") {
    return `placeholder published by '${by.name ?? "unknown"}', not a release identity`;
  }
  return undefined;
}

/** The entries of an uncompressed ustar archive: `[{ path, size, type, data }]`. */
function tarEntries(tar) {
  const out = [];
  for (let off = 0; off + 512 <= tar.length; ) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const field = (start, len) => header.subarray(start, start + len).toString("utf8").replace(/\0.*$/s, "");
    const prefix = field(345, 155);
    const path = (prefix ? `${prefix}/` : "") + field(0, 100);
    const size = Number.parseInt(field(124, 12).trim() || "0", 8);
    const type = field(156, 1) || "0";
    const data = tar.subarray(off + 512, off + 512 + size);
    out.push({ path, size, type, data });
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

/** Why the placeholder's tarball bytes are NOT the benign stub (`undefined` when they are): they
 * must match the manifest's `dist.integrity`, and hold only `package/package.json` (exactly name,
 * version, `stub: true` and the placeholder description) plus at most a `package/README.md` — no
 * code. */
export function stagePlaceholderTarballProblem({ name, tgz, integrity }) {
  if (!integrity || npmIntegrity(tgz) !== integrity) return "placeholder tarball does not match its integrity";
  let entries;
  try {
    entries = tarEntries(gunzipSync(tgz));
  } catch (e) {
    return `placeholder tarball is unreadable (${e.message})`;
  }
  const files = entries.filter((e) => e.type === "0" || e.type === "\0");
  const others = entries.filter((e) => !(e.type === "0" || e.type === "\0" || e.type === "5"));
  if (others.length > 0) return `placeholder tarball holds non-file entries [${others.map((e) => e.path).join(", ")}]`;
  const paths = files.map((f) => f.path).sort();
  const allowed = new Set(["package/package.json", "package/README.md"]);
  if (!paths.includes("package/package.json") || paths.some((p) => !allowed.has(p))) {
    return `placeholder tarball holds [${paths.join(", ")}], not just package.json (+ README.md)`;
  }
  let pkg;
  try {
    pkg = JSON.parse(files.find((f) => f.path === "package/package.json").data.toString("utf8"));
  } catch {
    return "placeholder package.json is unreadable";
  }
  const keys = Object.keys(pkg).sort().join(",");
  if (keys !== "description,name,stub,version" || pkg.name !== name || pkg.version !== STAGE_PLACEHOLDER_VERSION || pkg.stub !== true || pkg.description !== STAGE_PLACEHOLDER_DESCRIPTION) {
    return `placeholder package.json is not the stub (${keys})`;
  }
  return undefined;
}

/** The npm decision for `name@version` given the packument, the version's attestations and the
 * local tarball's integrity (`sha512-<base64>`): skip only OUR identical version (same bytes AND a
 * locally verified release provenance); anything else that exists fails. */
export async function decideNpm({ name, version, status, packument, attestationsJson, localIntegrity, expected, provenance = DEFAULT_PROVENANCE, verifyBundle }) {
  const pre = preflightNpm({ name, status, packument, expected });
  if (pre.action === "fail") return pre;
  const m = packument?.versions?.[version];
  if (status === 404 || !m) return ok("publish", `${name}@${version}: not published yet`);
  const integrity = m.dist?.integrity;
  if (!localIntegrity || integrity !== localIntegrity) {
    return fail(`${name}@${version}: already on npm with integrity ${integrity ?? "none"}, but the local tarball is ${localIntegrity ?? "missing"} — refusing to skip`);
  }
  const tpWhy = trustedPublisherProblem(m);
  if (tpWhy) return fail(`${name}@${version}: already on npm, but ${tpWhy} — refusing to skip`);
  const why = await provenanceProblem({ attestationsJson, name, version, sha512Hex: integrityHex(localIntegrity), expected: provenance, verifyBundle });
  if (why) return fail(`${name}@${version}: already on npm, but ${why} — refusing to skip`);
  return ok("skip", `${name}@${version}: already published from ${provenance.repository} (${provenance.workflow}) with the identical tarball`);
}

/** sigstore-js `verify`, from the guard's own pinned dependency set (`scripts/release-guard`,
 * `npm ci --prefix scripts/release-guard`). Loaded lazily: only the npm paths need it. */
export async function sigstoreVerifier() {
  const { createRequire } = await import("node:module");
  const require = createRequire(new URL("./release-guard/package.json", import.meta.url));
  let mod;
  try {
    mod = await import(pathToFileURL(require.resolve("sigstore")).href);
  } catch (e) {
    throw new Error(`sigstore is not installed: run \`npm ci --prefix scripts/release-guard\` (${e.message})`);
  }
  return (bundle, policy) => mod.verify(bundle, policy);
}

/** The scope packages to check in `preflight-npm`: the release's packages plus every package the
 * registry search lists under the scope (a squatter's package in our scope means the scope is not
 * ours). */
export function scopePackages(scope, releasePackages, searchJson) {
  const found = (searchJson?.objects ?? []).map((o) => o?.package?.name).filter((n) => typeof n === "string" && n.startsWith(`${scope}/`));
  return [...new Set([...releasePackages, ...found])].sort();
}

export function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

export function npmIntegrity(bytes) {
  return `sha512-${createHash("sha512").update(bytes).digest("base64")}`;
}

function identities(envName, defaults) {
  const raw = process.env[envName];
  return raw ? raw.split(",").map((s) => s.trim()).filter(Boolean) : defaults;
}

const UA = "boatramp-release-guard (info@giacomocariello.com)";

function provenanceIdentity() {
  return {
    repository: process.env.BOATRAMP_PROVENANCE_REPO || DEFAULT_PROVENANCE.repository,
    workflow: process.env.BOATRAMP_PROVENANCE_WORKFLOW || DEFAULT_PROVENANCE.workflow,
  };
}

async function getJson(url, extraHeaders = {}) {
  const res = await fetch(url, { headers: { "user-agent": UA, accept: "application/json", ...extraHeaders } });
  const status = res.status;
  const json = status === 200 ? await res.json() : null;
  return { status, json };
}

function report(d) {
  if (d.action === "fail") {
    console.error(`release-registry-guard: FAIL: ${d.reason}`);
    return false;
  }
  console.error(`release-registry-guard: ${d.reason}`);
  return true;
}

async function main(argv) {
  const [cmd, ...args] = argv;
  const cratesOwners = identities("BOATRAMP_CRATES_OWNERS", DEFAULT_CRATES_OWNERS);
  const npmPublishers = identities("BOATRAMP_NPM_PUBLISHERS", DEFAULT_NPM_PUBLISHERS);
  const api = "https://crates.io/api/v1/crates";
  switch (cmd) {
    case "crate": {
      const [name, version, file] = args;
      if (!name || !version) throw new Error("usage: crate <name> <version> [local .crate]");
      const owners = await getJson(`${api}/${name}/owners`);
      const ver = await getJson(`${api}/${name}/${version}`);
      const d = decideCrate({
        name, version, expected: cratesOwners,
        ownersStatus: owners.status, ownersJson: owners.json,
        versionStatus: ver.status, versionJson: ver.json,
        localSha256: file ? sha256Hex(readFileSync(file)) : undefined,
        trustpubRepo: process.env.BOATRAMP_TRUSTPUB_REPO || DEFAULT_TRUSTPUB_REPO,
      });
      if (!report(d)) return 1;
      console.log(d.action);
      return 0;
    }
    case "npm": {
      const [name, version, file] = args;
      if (!name || !version || !file) throw new Error("usage: npm <package> <version> <local .tgz>");
      const p = await getJson(`https://registry.npmjs.org/${name.replace("/", "%2f")}`);
      const att = p.json?.versions?.[version]
        ? await getJson(`https://registry.npmjs.org/-/npm/v1/attestations/${name}@${version}`)
        : { json: null };
      const d = await decideNpm({
        name, version, expected: npmPublishers, status: p.status, packument: p.json,
        attestationsJson: att.json, localIntegrity: npmIntegrity(readFileSync(file)),
        provenance: provenanceIdentity(), verifyBundle: await sigstoreVerifier(),
      });
      if (!report(d)) return 1;
      console.log(d.action);
      return 0;
    }
    case "preflight-crates": {
      // `--require-existing`: the Trusted Publishing release path, which cannot create a crate.
      const requireExisting = args.includes("--require-existing");
      let good = true;
      for (const name of args.filter((a) => a !== "--require-existing")) {
        const owners = await getJson(`${api}/${name}/owners`);
        good = report(preflightCrate({ name, ownersStatus: owners.status, ownersJson: owners.json, expected: cratesOwners })) && good;
        if (requireExisting) good = report(requireExistingCrate({ name, ownersStatus: owners.status })) && good;
      }
      if (!good) return 1;
      console.log("ok");
      return 0;
    }
    case "preflight-npm": {
      const [scope, ...pkgs] = args;
      if (!scope?.startsWith("@")) throw new Error("usage: preflight-npm <@scope> <package>...");
      const search = await getJson(`https://registry.npmjs.org/-/v1/search?text=scope:${scope.slice(1)}&size=250`);
      if (search.status !== 200) {
        console.error(`release-registry-guard: FAIL: npm search for ${scope} returned HTTP ${search.status}`);
        return 1;
      }
      let good = true;
      for (const name of scopePackages(scope, pkgs, search.json)) {
        const p = await getJson(`https://registry.npmjs.org/${name.replace("/", "%2f")}`);
        const pre = preflightNpm({ name, status: p.status, packument: p.json, expected: npmPublishers });
        good = report(pre) && good;
        if (pre.action === "fail" || p.status !== 200) continue;
        // Every published version must carry this repo's release provenance — except npm's own
        // staged-publishing placeholder of OUR package, matched narrowly (manifest AND tarball).
        for (const [ver, m] of Object.entries(p.json?.versions ?? {})) {
          if (ver === STAGE_PLACEHOLDER_VERSION) {
            let why = stagePlaceholderProblem({ name, version: ver, manifest: m, expected: npmPublishers });
            if (!why) {
              const res = await fetch(m.dist.tarball, { headers: { "user-agent": UA } });
              why = res.status === 200
                ? stagePlaceholderTarballProblem({ name, tgz: Buffer.from(await res.arrayBuffer()), integrity: m.dist.integrity })
                : `placeholder tarball fetch returned HTTP ${res.status}`;
            }
            good = (why ? report(fail(`${name}@${ver}: ${why}`)) : report(ok("ok", `${name}@${ver}: npm's staged-publishing placeholder (benign)`))) && good;
            continue;
          }
          const tpWhy = trustedPublisherProblem(m);
          if (tpWhy) {
            good = report(fail(`${name}@${ver}: ${tpWhy}`)) && good;
            continue;
          }
          const att = await getJson(`https://registry.npmjs.org/-/npm/v1/attestations/${name}@${ver}`);
          const why = await provenanceProblem({
            attestationsJson: att.json, name, version: ver, sha512Hex: integrityHex(m?.dist?.integrity),
            expected: provenanceIdentity(), verifyBundle: await sigstoreVerifier(),
          });
          if (why) good = report(fail(`${name}@${ver}: ${why}`)) && good;
        }
      }
      if (!good) return 1;
      console.log("ok");
      return 0;
    }
    case "preflight-environments": {
      // The release's registry environments still gate a publish: required reviewers, and
      // deployments only from `v*` tags. GITHUB_TOKEN (optional; `actions: read`) is sent to
      // api.github.com only, to avoid the unauthenticated rate limit.
      const [repo, ...envs] = args;
      if (!repo?.includes("/") || envs.length === 0) throw new Error("usage: preflight-environments <owner/repo> <environment>...");
      const gh = { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" };
      if (process.env.GITHUB_TOKEN) gh.authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      let good = true;
      for (const name of envs) {
        const base = `https://api.github.com/repos/${repo}/environments/${encodeURIComponent(name)}`;
        const env = await getJson(base, gh);
        const pol = env.status === 200 ? await getJson(`${base}/deployment-branch-policies?per_page=100`, gh) : { status: 0, json: null };
        const why = environmentProblem({ name, envStatus: env.status, env: env.json, policiesStatus: pol.status, policies: pol.json });
        good = report(why ? fail(why) : ok("ok", `environment '${name}': required reviewers + v* tags only`)) && good;
        if (!why) for (const note of environmentNotes({ name, env: env.json })) console.error(`release-registry-guard: note: ${note}`);
      }
      if (!good) return 1;
      console.log("ok");
      return 0;
    }
    case "verify-selftest": {
      // Proves the LOCAL verifier works end to end (trust root, Fulcio chain, Rekor, identity
      // pinning) on a public package with a known provenance identity: it must verify for its
      // real identity and be REJECTED for ours.
      const verifyBundle = await sigstoreVerifier();
      const name = "sigstore";
      const version = "3.0.0";
      const att = await getJson(`https://registry.npmjs.org/-/npm/v1/attestations/${name}@${version}`);
      const p = await getJson(`https://registry.npmjs.org/${name}/${version}`);
      const sha512Hex = integrityHex(p.json?.dist?.integrity);
      const slsa = (att.json?.attestations ?? []).find((a) => a?.predicateType === "https://slsa.dev/provenance/v1");
      await verifyBundle(slsa.bundle, {
        certificateIdentityURI: "https://github.com/sigstore/sigstore-js/.github/workflows/release.yml@refs/heads/main",
        certificateIssuer: GITHUB_OIDC_ISSUER,
      });
      const ours = await provenanceProblem({ attestationsJson: att.json, name, version, sha512Hex, expected: provenanceIdentity(), verifyBundle });
      if (!ours || !ours.includes("does not verify")) throw new Error(`a foreign provenance was not rejected: ${ours}`);
      console.error(`release-registry-guard: verifier self-test: ${name}@${version} verifies for its own identity and is rejected for ours`);
      console.log("ok");
      return 0;
    }
    default:
      throw new Error(`unknown command '${cmd ?? ""}' (crate | npm | preflight-crates | preflight-npm | preflight-environments | verify-selftest)`);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`release-registry-guard: FAIL: ${err.message}`);
      process.exit(1);
    },
  );
}
