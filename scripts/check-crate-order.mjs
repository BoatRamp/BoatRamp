#!/usr/bin/env node
// Static publish-order gate for `just publish` (no network): the justfile's `crate_order` must list
// EXACTLY the publishable workspace crates, each after every workspace crate it depends on.
//
// Fails when:
//   (a) a publishable workspace crate (`publish` not `false`) is missing from `crate_order`;
//   (b) `crate_order` lists a crate that is not a publishable workspace member (or lists one twice);
//   (c) a crate comes before one of its NORMAL or BUILD workspace dependencies (dev-dependencies are
//       ignored, as `cargo publish` strips them).
// A dependency on an UNPUBLISHABLE workspace crate is reported too: the published crate could not
// resolve it from the registry.
//
//   node scripts/check-crate-order.mjs            (reads `cargo metadata --no-deps` + ./justfile)
// The decision is the pure `checkCrateOrder` (unit-tested in check-crate-order.test.mjs).
// `just publish-dry` remains the manual, network-backed packaging check.

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** The `crate_order := "…"` list from justfile text. */
export function parseCrateOrder(justfile) {
  const m = /^crate_order\s*:=\s*"([^"]*)"/m.exec(justfile);
  if (!m) throw new Error("justfile has no `crate_order := \"…\"` line");
  return m[1].split(/\s+/).filter(Boolean);
}

/**
 * `packages`: `cargo metadata --no-deps` packages (`name`, `publish`, `dependencies[{name, kind,
 * path}]`). `order`: the `crate_order` names. Returns the problems (empty = ok).
 */
export function checkCrateOrder(packages, order) {
  const problems = [];
  const byName = new Map(packages.map((p) => [p.name, p]));
  // `publish: []` (an empty registry list) and `publish: false` both mean unpublishable.
  const publishable = (p) => !(p.publish === false || (Array.isArray(p.publish) && p.publish.length === 0));
  const listed = new Map();
  order.forEach((name, i) => {
    if (listed.has(name)) problems.push(`(b) ${name} is listed twice in crate_order`);
    else listed.set(name, i);
    const p = byName.get(name);
    if (!p) problems.push(`(b) crate_order lists ${name}, which is not a workspace crate`);
    else if (!publishable(p)) problems.push(`(b) crate_order lists ${name}, which is publish = false`);
  });
  for (const p of packages) {
    if (publishable(p) && !listed.has(p.name)) {
      problems.push(`(a) ${p.name} is publishable but missing from crate_order (add it after its workspace deps)`);
    }
  }
  for (const name of order) {
    const p = byName.get(name);
    if (!p) continue;
    for (const d of p.dependencies ?? []) {
      // Workspace deps are the path deps onto a member; dev-deps are stripped at publish.
      if (d.kind === "dev" || !d.path || !byName.has(d.name) || d.name === name) continue;
      const dep = byName.get(d.name);
      if (!publishable(dep)) {
        problems.push(`(c) ${name} depends on ${d.name}, which is publish = false (it would not resolve from the registry)`);
        continue;
      }
      if (listed.has(d.name) && listed.get(d.name) > listed.get(name)) {
        problems.push(`(c) ${name} is published before its ${d.kind ?? "normal"} dependency ${d.name}`);
      }
    }
  }
  return [...new Set(problems)];
}

function main() {
  const meta = JSON.parse(
    execFileSync("cargo", ["metadata", "--no-deps", "--format-version", "1"], { encoding: "utf8", maxBuffer: 64 << 20 }),
  );
  const order = parseCrateOrder(readFileSync("justfile", "utf8"));
  const problems = checkCrateOrder(meta.packages, order);
  if (problems.length) {
    for (const p of problems) console.error(`::error::crate order: ${p}`);
    return 1;
  }
  console.log(`crate order OK: ${order.length} publishable crates, each after its workspace dependencies`);
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  process.exit(main());
}
