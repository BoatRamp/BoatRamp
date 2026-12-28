#!/usr/bin/env node
// One-time OWNER setup for crates.io Trusted Publishing: adds this repository's GitHub trusted
// publisher to every crate the release publishes (`crate_order` in the justfile).
//
//   CRATES_IO_TOKEN=<your crates.io API token> node scripts/configure-trusted-publishing.mjs [--dry-run]
//
// The token is YOURS (crates.io → Account Settings → API Tokens → New Token): give it the
// `trusted-publishing` endpoint scope (crates.io refuses legacy unscoped tokens here) and a crate
// scope covering `boatramp` and `boatramp-*` (or no crate scope); a short expiry is fine. Your
// crates.io account must own every crate, have a verified email and a linked GitHub account. The
// token is read from the environment only — never stored, logged or printed — and is sent only to
// https://crates.io. Revoke it when you are done.
//
// Idempotent: each crate's existing configs are listed first, and a config is added only when no
// config for exactly this repository + workflow + environment exists. `--dry-run` lists and
// reports what it WOULD add, without changing anything.
//
// Configured publisher (must match release.yml's `crates-io` job): repository BoatRamp/BoatRamp,
// workflow `release.yml`, environment `crates-io`. Override for a fork with
// TRUSTPUB_REPO=owner/name, TRUSTPUB_WORKFLOW=file.yml, TRUSTPUB_ENVIRONMENT=name.
//
// API: https://crates.io/api/openapi.json (`/api/v1/trusted_publishing/github_configs`); docs:
// https://crates.io/docs/trusted-publishing
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const API = "https://crates.io/api/v1";
const UA = "boatramp-configure-trusted-publishing (https://github.com/BoatRamp/BoatRamp)";

/** The crate names in the justfile's `crate_order := "…"`. */
export function crateOrder(justfile) {
  const m = justfile.match(/^crate_order\s*:=\s*"([^"]+)"/m);
  if (!m) throw new Error("no `crate_order := \"…\"` in the justfile");
  return m[1].split(/\s+/).filter(Boolean);
}

/** Does one of `configs` already name exactly this publisher? (crates.io stores the environment as
 * null when unset; compare case-sensitively like GitHub's OIDC claims, except the owner/repo,
 * which GitHub treats case-insensitively.) */
export function hasConfig(configs, { owner, repo, workflow, environment }) {
  return (configs ?? []).some(
    (c) =>
      c.repository_owner?.toLowerCase() === owner.toLowerCase() &&
      c.repository_name?.toLowerCase() === repo.toLowerCase() &&
      c.workflow_filename === workflow &&
      (c.environment ?? null) === (environment ?? null),
  );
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
  const dryRun = argv.includes("--dry-run");
  const unknown = argv.filter((a) => a !== "--dry-run");
  if (unknown.length) throw new Error(`unknown argument(s): ${unknown.join(" ")} (only --dry-run)`);

  const token = process.env.CRATES_IO_TOKEN;
  if (!token) throw new Error("set CRATES_IO_TOKEN to your crates.io API token (scope: trusted-publishing)");
  const [owner, repo] = (process.env.TRUSTPUB_REPO || "BoatRamp/BoatRamp").split("/");
  if (!owner || !repo) throw new Error("TRUSTPUB_REPO must be owner/name");
  const workflow = process.env.TRUSTPUB_WORKFLOW || "release.yml";
  const environment = process.env.TRUSTPUB_ENVIRONMENT ?? "crates-io";
  const want = { owner, repo, workflow, environment: environment || null };

  const root = join(dirname(fileURLToPath(import.meta.url)), "..");
  const crates = crateOrder(readFileSync(join(root, "justfile"), "utf8"));
  console.log(`${dryRun ? "[dry run] " : ""}trusted publisher ${owner}/${repo} · ${workflow} · environment ${want.environment ?? "(any)"} → ${crates.length} crates`);

  let added = 0, present = 0, failed = 0;
  const missing = [];
  for (const crate of crates) {
    try {
      const exists = await call("GET", `/crates/${encodeURIComponent(crate)}`, undefined);
      if (exists.status === 404) {
        // Trusted Publishing cannot create a crate: its first version needs a token publish.
        missing.push(crate);
        console.log(`  ${crate}: NOT on crates.io yet — publish its first version with a token, then re-run`);
        continue;
      }
      const configs = await listConfigs(crate, token);
      if (hasConfig(configs, want)) {
        present++;
        console.log(`  ${crate}: already configured`);
        continue;
      }
      if (dryRun) {
        console.log(`  ${crate}: would add`);
        continue;
      }
      const r = await call("POST", "/trusted_publishing/github_configs", token, {
        github_config: { crate, repository_owner: owner, repository_name: repo, workflow_filename: workflow, environment: want.environment },
      });
      if (r.status !== 200) throw new Error(detail(r));
      added++;
      console.log(`  ${crate}: added (config ${r.json?.github_config?.id ?? "?"})`);
    } catch (e) {
      if (e.fatal) throw e; // a bad token fails every crate the same way: stop at the first
      failed++;
      console.error(`  ${crate}: FAILED: ${e.message}`);
    }
  }
  console.log(`${dryRun ? "[dry run] " : ""}${added} added, ${present} already configured, ${missing.length} not yet on crates.io, ${failed} failed`);
  return failed > 0 || missing.length > 0 ? 1 : 0;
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
