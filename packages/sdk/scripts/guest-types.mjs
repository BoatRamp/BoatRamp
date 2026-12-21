// Generate the low-level `.d.ts` typings for the `boatramp:handlers/*` (and WASI) module
// specifiers into the gitignored, packaged `types/` (plan §4.2), with the pinned jco's
// `guest-types` (spike f, crates/boatramp-sdk/SPIKES.md).
//
// jco takes ONE WIT directory, so this assembles a merged tree in a temp dir: the SDK's own worlds
// (`crates/boatramp-sdk/sdk-wit/world.wit`, the maximal `boatramp:sdk/all` world: every import and every entry point) at the root,
// and as `deps/` the staged canonical package (`wit/world.wit` → `deps/handlers/`, plus its
// `deps/*`) and the SDK's vendored WASI 0.2.10 packages.
import { cpSync, existsSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "..");
const wit = join(pkg, "wit");
const sdkWit = join(pkg, "../../crates/boatramp-sdk/sdk-wit");
for (const [what, p] of [
  ["staged host WIT (run `npm run stage-wit`)", join(wit, "world.wit")],
  ["SDK worlds (crates/boatramp-sdk/sdk-wit)", join(sdkWit, "world.wit")],
]) {
  if (!existsSync(p)) {
    console.error(`@boatramp/sdk guest-types: missing ${what}: ${p}`);
    process.exit(1);
  }
}

const merged = mkdtempSync(join(tmpdir(), "boatramp-sdk-wit-"));
try {
  cpSync(join(sdkWit, "world.wit"), join(merged, "world.wit"));
  cpSync(join(wit, "world.wit"), join(merged, "deps/handlers/world.wit"));
  for (const d of readdirSync(join(wit, "deps"))) {
    cpSync(join(wit, "deps", d), join(merged, "deps", d), { recursive: true });
  }
  for (const d of readdirSync(join(sdkWit, "deps"))) {
    cpSync(join(sdkWit, "deps", d), join(merged, "deps", d), { recursive: true });
  }
  const types = join(pkg, "types");
  rmSync(types, { recursive: true, force: true });
  execFileSync(
    join(pkg, "node_modules/.bin/jco"),
    ["guest-types", merged, "-n", "boatramp:sdk/all", "-o", types, "-q"],
    { stdio: "inherit" },
  );
} finally {
  rmSync(merged, { recursive: true, force: true });
}
