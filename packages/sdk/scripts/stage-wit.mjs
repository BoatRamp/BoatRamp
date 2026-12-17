// Stage the canonical host WIT into this package's gitignored `wit/` (ratified decision D2) —
// the npm twin of crates/boatramp-sdk/build.rs — and the SDK's committed WASI deps + worlds
// (`crates/boatramp-sdk/sdk-wit/`) into the gitignored `sdk-wit/` the JS build composes a
// component's WIT from. Both follow the same rules:
//   - neighbour present (in the boatramp repo): copy when `wit/` is missing, re-copy when it is
//     stale (differs), otherwise do nothing;
//   - neighbour missing, `wit/` present: do nothing;
//   - neither: fail loudly, so a forgotten staging step is a red `npm pack`, not a broken package.
// The release path re-stages fresh (`rm -rf packages/sdk/wit && cp -R …`) before `npm publish`.
import { cpSync, existsSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "..");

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

function stage(dirName, neighbourRel) {
  const target = join(pkg, dirName);
  const neighbour = join(pkg, "../..", neighbourRel);
  if (existsSync(join(neighbour, "world.wit"))) {
    if (!existsSync(join(target, "world.wit")) || !same(neighbour, target)) {
      rmSync(target, { recursive: true, force: true });
      cpSync(neighbour, target, { recursive: true });
      console.error(`staged ${relative(pkg, target)}/ from ${neighbourRel}`);
    }
  } else if (!existsSync(join(target, "world.wit"))) {
    console.error(
      `@boatramp/sdk: ${dirName}/ is missing.\n` +
        `Expected ${join(target, "world.wit")} (the gitignored copy of ${neighbourRel}/).\n` +
        `Stage it first: rm -rf packages/sdk/${dirName} && cp -R ${neighbourRel} packages/sdk/${dirName}\n` +
        "(`just sdk-stage-wit` does this for you).",
    );
    process.exit(1);
  }
}

stage("wit", "crates/boatramp-handlers/wit");
stage("sdk-wit", "crates/boatramp-sdk/sdk-wit");
