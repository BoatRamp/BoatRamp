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
//   - it was published by the expected release identity (crates.io: the crate's owners include it
//     and the version's `published_by` is it; npm: the version's `_npmUser` and every maintainer),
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
// Exit 0 with the decision on stdout; exit 1 with the reason on stderr on FAIL.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** The release identities. crates.io: the owner of every published boatramp crate (login, as
 * `GET /api/v1/crates/boatramp/owners` reports it). npm: the accounts allowed to have published
 * `@boatramp/*` — the owner's account, and npm's Trusted Publishing identity once that replaces
 * the bootstrap token. Override (comma-separated) with BOATRAMP_CRATES_OWNERS /
 * BOATRAMP_NPM_PUBLISHERS. */
export const DEFAULT_CRATES_OWNERS = ["giacomocariello"];
export const DEFAULT_NPM_PUBLISHERS = ["giacomocariello", "GitHub Actions"];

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
  if (!logins.some((l) => expected.includes(l))) {
    return fail(`${name}: crates.io owners [${logins.join(", ")}] do not include the release owner [${expected.join(", ")}] — a foreign crate holds this name`);
  }
  return ok("ok", `${name}: owned by ${logins.join(", ")}`);
}

/** The crates.io decision for `name@version`, given the owners lookup, the version lookup
 * (`/crates/<c>/<v>`) and the sha256 (hex) of the locally packaged `.crate`. */
export function decideCrate({ name, version, ownersStatus, ownersJson, versionStatus, versionJson, localSha256, expected }) {
  const owner = preflightCrate({ name, ownersStatus, ownersJson, expected });
  if (owner.action === "fail") return owner;
  if (versionStatus === 404) return ok("publish", `${name}@${version}: not published yet`);
  if (versionStatus !== 200) return fail(`${name}@${version}: crates.io version lookup returned HTTP ${versionStatus}`);
  if (ownersStatus === 404) {
    return fail(`${name}@${version}: the version exists but the crate has no owners record — refusing to skip`);
  }
  const v = versionJson?.version ?? {};
  const by = v.published_by?.login;
  if (!by || !expected.includes(by)) {
    return fail(`${name}@${version}: already on crates.io but published by '${by ?? "unknown"}', not the release owner — refusing to skip`);
  }
  if (!localSha256 || typeof v.checksum !== "string" || v.checksum.toLowerCase() !== localSha256.toLowerCase()) {
    return fail(`${name}@${version}: already on crates.io with checksum ${v.checksum ?? "none"}, but the local package is ${localSha256 ?? "missing"} — refusing to skip`);
  }
  return ok("skip", `${name}@${version}: already published by ${by} with the identical package`);
}

/** Maintainer names of an npm packument / version manifest. */
function maintainerNames(m) {
  return (m?.maintainers ?? []).map((x) => (typeof x === "string" ? x.split(" <")[0] : x?.name)).filter(Boolean);
}

/** Is the npm package ours (or free)? `packument` is `GET /<pkg>` (status `status`). */
export function preflightNpm({ name, status, packument, expected }) {
  if (status === 404) return ok("ok", `${name}: not on npm yet (claimed by this publish)`);
  if (status !== 200) return fail(`${name}: npm lookup returned HTTP ${status}`);
  const maint = maintainerNames(packument);
  const foreignMaint = maint.filter((n) => !expected.includes(n));
  if (maint.length === 0 || foreignMaint.length > 0) {
    return fail(`${name}: npm maintainers [${maint.join(", ")}] include accounts outside the release identities [${expected.join(", ")}]`);
  }
  for (const [ver, m] of Object.entries(packument?.versions ?? {})) {
    const by = m?._npmUser?.name;
    if (!by || !expected.includes(by)) {
      return fail(`${name}@${ver}: published by '${by ?? "unknown"}', outside the release identities [${expected.join(", ")}]`);
    }
  }
  return ok("ok", `${name}: maintained by ${maint.join(", ")}`);
}

/** The npm decision for `name@version` given the packument and the local tarball's integrity
 * (`sha512-<base64>`). */
export function decideNpm({ name, version, status, packument, localIntegrity, expected }) {
  const pre = preflightNpm({ name, status, packument, expected });
  if (pre.action === "fail") return pre;
  const m = packument?.versions?.[version];
  if (status === 404 || !m) return ok("publish", `${name}@${version}: not published yet`);
  const integrity = m.dist?.integrity;
  if (!localIntegrity || integrity !== localIntegrity) {
    return fail(`${name}@${version}: already on npm with integrity ${integrity ?? "none"}, but the local tarball is ${localIntegrity ?? "missing"} — refusing to skip`);
  }
  return ok("skip", `${name}@${version}: already published by ${m._npmUser?.name} with the identical tarball`);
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

async function getJson(url) {
  const res = await fetch(url, { headers: { "user-agent": UA, accept: "application/json" } });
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
      });
      if (!report(d)) return 1;
      console.log(d.action);
      return 0;
    }
    case "npm": {
      const [name, version, file] = args;
      if (!name || !version || !file) throw new Error("usage: npm <package> <version> <local .tgz>");
      const p = await getJson(`https://registry.npmjs.org/${name.replace("/", "%2f")}`);
      const d = decideNpm({
        name, version, expected: npmPublishers, status: p.status, packument: p.json,
        localIntegrity: npmIntegrity(readFileSync(file)),
      });
      if (!report(d)) return 1;
      console.log(d.action);
      return 0;
    }
    case "preflight-crates": {
      let good = true;
      for (const name of args) {
        const owners = await getJson(`${api}/${name}/owners`);
        good = report(preflightCrate({ name, ownersStatus: owners.status, ownersJson: owners.json, expected: cratesOwners })) && good;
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
        good = report(preflightNpm({ name, status: p.status, packument: p.json, expected: npmPublishers })) && good;
      }
      if (!good) return 1;
      console.log("ok");
      return 0;
    }
    default:
      throw new Error(`unknown command '${cmd ?? ""}' (crate | npm | preflight-crates | preflight-npm)`);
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
