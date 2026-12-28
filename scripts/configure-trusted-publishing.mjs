#!/usr/bin/env node
// OWNER setup for crates.io Trusted Publishing on every crate the release publishes
// (`crate_order` in the justfile). Two phases, both idempotent:
//
//   1. Before the first trusted release — add this repository's GitHub trusted publisher:
//        CRATES_IO_TOKEN=… node scripts/configure-trusted-publishing.mjs [--dry-run]
//   2. After the first SUCCESSFUL trusted release — refuse token uploads for good:
//        CRATES_IO_TOKEN=… node scripts/configure-trusted-publishing.mjs --trustpub-only [--dry-run]
//      Per crate this sets crates.io's "Trusted Publishing only" (`trustpub_only`), and ONLY when the
//      crate's newest version was itself published by Trusted Publishing from this repository and
//      this repository's trusted publisher is configured — so it can never lock a crate out.
//
// The token is YOURS (crates.io → Account Settings → API Tokens → New Token): give it the
// `trusted-publishing` endpoint scope (crates.io refuses legacy unscoped tokens here) and a crate
// scope covering `boatramp` and `boatramp-*` (or no crate scope); a short expiry is fine. Your
// crates.io account must own every crate, have a verified email and a linked GitHub account. The
// token is read from the environment only — never stored, logged or printed — and is sent only to
// https://crates.io. Revoke it when you are done.
//
// Each crate's existing trusted-publisher configs are listed first. A config is added only when
// none names exactly this repository + workflow + environment. Any OTHER config on the crate (a
// different repository or workflow, another environment, or one valid in ANY environment) is
// listed and fails the run — it is another way to publish the crate — unless `--allow-extra`.
// `--dry-run` reports what it WOULD change, without changing anything.
//
// Configured publisher (must match release.yml's `crates-io` job): repository BoatRamp/BoatRamp,
// workflow `release.yml`, environment `crates-io`. Override for a fork with TRUSTPUB_REPO=owner/name,
// TRUSTPUB_WORKFLOW=file.yml, TRUSTPUB_ENVIRONMENT=name. A config valid in any environment (no
// environment) is broader than the release needs: an empty TRUSTPUB_ENVIRONMENT is refused unless
// `--any-environment` is given.
//
// API: https://crates.io/api/openapi.json (`/api/v1/trusted_publishing/github_configs`,
// `PATCH /api/v1/crates/{name}`); docs: https://crates.io/docs/trusted-publishing
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const API = "https://crates.io/api/v1";
const UA = "boatramp-configure-trusted-publishing (https://github.com/BoatRamp/BoatRamp)";
const FLAGS = ["--dry-run", "--any-environment", "--allow-extra", "--trustpub-only"];

/** The crate names in the justfile's `crate_order := "…"`. */
export function crateOrder(justfile) {
  const m = justfile.match(/^crate_order\s*:=\s*"([^"]+)"/m);
  if (!m) throw new Error("no `crate_order := \"…\"` in the justfile");
  return m[1].split(/\s+/).filter(Boolean);
}

/** The run's options from argv + env. Throws on an unknown flag, a malformed repository, or an
 * empty environment without `--any-environment` (and on `--any-environment` with an environment). */
export function resolveOptions(argv, env) {
  const unknown = argv.filter((a) => !FLAGS.includes(a));
  if (unknown.length) throw new Error(`unknown argument(s): ${unknown.join(" ")} (${FLAGS.join(" | ")})`);
  const has = (f) => argv.includes(f);
  const [owner, repo, ...rest] = (env.TRUSTPUB_REPO || "BoatRamp/BoatRamp").split("/");
  if (!owner || !repo || rest.length) throw new Error("TRUSTPUB_REPO must be owner/name");
  const workflow = env.TRUSTPUB_WORKFLOW || "release.yml";
  const environment = env.TRUSTPUB_ENVIRONMENT ?? "crates-io";
  if (has("--any-environment")) {
    if (environment !== "") throw new Error("--any-environment needs TRUSTPUB_ENVIRONMENT set to the empty string");
  } else if (environment === "") {
    throw new Error("an empty TRUSTPUB_ENVIRONMENT would trust the workflow in ANY environment; pass --any-environment to mean that");
  }
  // crates.io records only the repository (plus run id and commit) of a trusted upload — not its
  // workflow or environment — so the --trustpub-only gate cannot tell OUR config's uploads from
  // another config's on the same repository. It therefore requires that our config be the crate's
  // ONLY trusted publisher, which `--allow-extra` would waive.
  if (has("--trustpub-only") && has("--allow-extra")) {
    throw new Error("--trustpub-only needs this repository's config to be each crate's only trusted publisher; it cannot be combined with --allow-extra");
  }
  return {
    dryRun: has("--dry-run"),
    allowExtra: has("--allow-extra"),
    trustpubOnly: has("--trustpub-only"),
    want: { owner, repo, workflow, environment: environment === "" ? null : environment },
  };
}

/** Is config `c` exactly this publisher? (crates.io stores "any environment" as null. GitHub
 * owner/repo compare case-insensitively; workflow and environment exactly, like the OIDC claims.) */
export function isOurs(c, { owner, repo, workflow, environment }) {
  return (
    c.repository_owner?.toLowerCase() === owner.toLowerCase() &&
    c.repository_name?.toLowerCase() === repo.toLowerCase() &&
    c.workflow_filename === workflow &&
    (c.environment ?? null) === (environment ?? null)
  );
}

/** Split a crate's configs into ours (exact match) and the rest. */
export function classifyConfigs(configs, want) {
  const ours = [];
  const extra = [];
  for (const c of configs ?? []) (isOurs(c, want) ? ours : extra).push(c);
  return { ours, extra };
}

/** Why the crate's OTHER configs fail the run (`undefined` when there are none, or `--allow-extra`):
 * each is another way to publish the crate. */
export function extraProblem(extra, allowExtra) {
  if (extra.length === 0 || allowExtra) return undefined;
  return `${extra.length} other trusted publisher(s) can also publish it — delete them on crates.io (crate Settings → Trusted Publishing) or pass --allow-extra`;
}

export function describeConfig(c) {
  return `${c.repository_owner}/${c.repository_name} · ${c.workflow_filename} · ${c.environment ? `environment ${c.environment}` : "ANY environment"} (id ${c.id})`;
}

/** Why `trustpub_only` must NOT be set on this crate yet (`undefined` when it may): our trusted
 * publisher must be configured and be the crate's ONLY one (crates.io's `trustpub_data` names the
 * repository but not the workflow or environment, so "from our repository" only means "from our
 * config" when no other config exists), and the crate's newest version must have been published
 * by Trusted Publishing from our repository — i.e. a trusted release already worked for it. Should
 * crates.io ever record the workflow (`workflow_filename`) or `environment`, they must match too. */
export function trustpubOnlyProblem({ configured, extraCount = 0, newestVersion, versionJson, want }) {
  if (!configured) return "this repository's trusted publisher is not configured on it (run without --trustpub-only first)";
  if (extraCount > 0) return "it has other trusted publishers; the lock requires this repository's config to be the only one";
  const tp = versionJson?.version?.trustpub_data;
  if (tp?.workflow_filename !== undefined && tp.workflow_filename !== want.workflow) {
    return `its newest version ${newestVersion ?? "?"} was published by workflow ${tp.workflow_filename}, not ${want.workflow}`;
  }
  if (tp?.environment !== undefined && (tp.environment ?? null) !== (want.environment ?? null)) {
    return `its newest version ${newestVersion ?? "?"} was published from environment ${tp.environment ?? "(none)"}, not ${want.environment ?? "(any)"}`;
  }
  const repoOk = tp?.provider === "github" && tp?.repository?.toLowerCase() === `${want.owner}/${want.repo}`.toLowerCase();
  if (!repoOk) {
    return `its newest version ${newestVersion ?? "?"} was not published by Trusted Publishing from ${want.owner}/${want.repo} — run the first trusted release before --trustpub-only`;
  }
  return undefined;
}

async function call(method, path, token, body) {
  const headers = { "user-agent": UA, accept: "application/json" };
  if (token) headers.authorization = token;
  if (body) headers["content-type"] = "application/json";
  const res = await fetch(`${API}${path}`, { method, headers, body: body ? JSON.stringify(body) : undefined });
  let json = null;
  try {
    json = await res.json();
  } catch {
    // non-JSON (rare): leave null
  }
  return { status: res.status, json };
}

const detail = (r) => (r.json?.errors ?? []).map((e) => e.detail).join("; ") || `HTTP ${r.status}`;

/** Every config of `crate` (follows the cursor pagination). */
async function listConfigs(crate, token) {
  const out = [];
  let query = `?crate=${encodeURIComponent(crate)}&per_page=100`;
  for (;;) {
    const r = await call("GET", `/trusted_publishing/github_configs${query}`, token);
    if (r.status === 401) throw Object.assign(new Error(`the token was refused: ${detail(r)}`), { fatal: true });
    if (r.status !== 200) throw new Error(`listing trusted publishers failed: ${detail(r)}`);
    out.push(...(r.json?.github_configs ?? []));
    const next = r.json?.meta?.next_page;
    if (!next) return out;
    query = next;
  }
}

async function main(argv) {
  const { dryRun, allowExtra, trustpubOnly, want } = resolveOptions(argv, process.env);
  const token = process.env.CRATES_IO_TOKEN;
  if (!token) throw new Error("set CRATES_IO_TOKEN to your crates.io API token (scope: trusted-publishing)");

  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const crates = crateOrder(readFileSync(join(root, "justfile"), "utf8"));
  const tag = dryRun ? "[dry run] " : "";
  console.log(`${tag}trusted publisher ${want.owner}/${want.repo} · ${want.workflow} · ${want.environment ? `environment ${want.environment}` : "ANY environment"} → ${crates.length} crates${trustpubOnly ? " (+ Trusted Publishing only)" : ""}`);

  const n = { added: 0, present: 0, locked: 0, failed: 0, missing: 0 };
  for (const crate of crates) {
    try {
      const info = await call("GET", `/crates/${encodeURIComponent(crate)}`, undefined);
      if (info.status === 404) {
        // Trusted Publishing cannot create a crate: its first version needs a token publish.
        n.missing++;
        console.log(`  ${crate}: NOT on crates.io yet — publish its first version with a token, then re-run`);
        continue;
      }
      if (info.status !== 200) throw new Error(`crate lookup failed: ${detail(info)}`);

      const { ours, extra } = classifyConfigs(await listConfigs(crate, token), want);
      for (const c of extra) console.log(`  ${crate}: OTHER trusted publisher: ${describeConfig(c)}`);
      const extraWhy = extraProblem(extra, allowExtra);
      if (extraWhy) throw new Error(extraWhy);

      let configured = ours.length > 0;
      if (configured) {
        n.present++;
        console.log(`  ${crate}: already configured`);
      } else if (dryRun) {
        console.log(`  ${crate}: would add`);
      } else {
        const r = await call("POST", "/trusted_publishing/github_configs", token, {
          github_config: { crate, repository_owner: want.owner, repository_name: want.repo, workflow_filename: want.workflow, environment: want.environment },
        });
        if (r.status !== 200) throw new Error(`adding the trusted publisher failed: ${detail(r)}`);
        configured = true;
        n.added++;
        console.log(`  ${crate}: added (config ${r.json?.github_config?.id ?? "?"})`);
      }

      if (!trustpubOnly) continue;
      if (info.json?.crate?.trustpub_only === true) {
        n.locked++;
        console.log(`  ${crate}: already Trusted Publishing only`);
        continue;
      }
      const newest = info.json?.crate?.newest_version;
      const ver = newest ? await call("GET", `/crates/${encodeURIComponent(crate)}/${encodeURIComponent(newest)}`, undefined) : { status: 0, json: null };
      const why = trustpubOnlyProblem({ configured, extraCount: extra.length, newestVersion: newest, versionJson: ver.status === 200 ? ver.json : null, want });
      if (why) throw new Error(`not setting Trusted Publishing only: ${why}`);
      if (dryRun) {
        console.log(`  ${crate}: would set Trusted Publishing only`);
        continue;
      }
      const r = await call("PATCH", `/crates/${encodeURIComponent(crate)}`, token, { crate: { trustpub_only: true } });
      if (r.status !== 200) throw new Error(`setting Trusted Publishing only failed: ${detail(r)}`);
      n.locked++;
      console.log(`  ${crate}: Trusted Publishing only`);
    } catch (e) {
      if (e.fatal) throw e; // a bad token fails every crate the same way: stop at the first
      n.failed++;
      console.error(`  ${crate}: FAILED: ${e.message}`);
    }
  }
  console.log(`${tag}${n.added} added, ${n.present} already configured${trustpubOnly ? `, ${n.locked} Trusted Publishing only` : ""}, ${n.missing} not yet on crates.io, ${n.failed} failed`);
  return n.failed > 0 || n.missing > 0 ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (err) => {
      console.error(`configure-trusted-publishing: ${err.message}`);
      process.exit(1);
    },
  );
}
