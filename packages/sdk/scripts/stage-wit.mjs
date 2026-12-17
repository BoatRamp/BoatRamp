// Stage the canonical host WIT into this package's gitignored `wit/` (ratified decision D2) —
// the npm twin of crates/boatramp-sdk/build.rs:
//   - neighbour present (in the boatramp repo): copy when `wit/` is missing, re-copy when it is
//     stale (differs), otherwise do nothing;
//   - neighbour missing, `wit/` present: do nothing;
//   - neither: fail loudly, so a forgotten staging step is a red `npm pack`, not a broken package.
// The release path re-stages fresh (`rm -rf packages/sdk/wit && cp -R …`) before `npm publish`.
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "..");
const wit = join(pkg, "wit");
const neighbour = join(pkg, "../../crates/boatramp-handlers/wit");

function files(root, dir = root, out = new Map()) {
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) files(root, p, out);
    else out.set(relative(root, p), readFileSync(p));
  }
  return out;
}

function same(a, b) {
  const fa = files(a);
  const fb = files(b);
  if (fa.size !== fb.size) return false;
  for (const [k, v] of fa) {
    const w = fb.get(k);
    if (!w || !v.equals(w)) return false;
  }
  return true;
}

if (existsSync(join(neighbour, "world.wit"))) {
  if (!existsSync(join(wit, "world.wit")) || !same(neighbour, wit)) {
    rmSync(wit, { recursive: true, force: true });
    cpSync(neighbour, wit, { recursive: true });
    console.error(`staged ${relative(pkg, wit)}/ from crates/boatramp-handlers/wit`);
  }
} else if (!existsSync(join(wit, "world.wit"))) {
  console.error(
    "@boatramp/sdk: the host WIT is missing.\n" +
      `Expected ${join(wit, "world.wit")} (the gitignored copy of crates/boatramp-handlers/wit/).\n` +
      "Stage it first: rm -rf packages/sdk/wit && cp -R crates/boatramp-handlers/wit packages/sdk/wit\n" +
      "(`just sdk-stage-wit` does this for you).",
  );
  process.exit(1);
}
