#!/usr/bin/env bash
# Merge-gate check that the SDK packages are SELF-CONTAINED as published
# (PLAN-first-party-ergonomic-sdk §3.2, ratified decision D2: the host WIT is copied at publish,
# never committed). Run from the repo root (CI: the `sdk-package` job; locally: `just sdk-package-check`).
#
#  1. stage the canonical WIT exactly as the release path does (`just sdk-stage-wit`);
#  2. `cargo package --list`: the crate carries wit/ == crates/boatramp-handlers/wit file for file,
#     sdk-wit/ == the committed sdk-wit, and nothing stray;
#  3. package boatramp-sdk-macros + boatramp-sdk, extract the .crate OUTSIDE the repo (no neighbour
#     to fall back on) and build it for wasm32-wasip2 — the published artifact compiles alone;
#  4. npm: `npm ci`, unit tests, then `npm pack --dry-run --json` must carry the same wit/ set, the
#     SDK's WASI deps + worlds as sdk-wit/ (== crates/boatramp-sdk/sdk-wit, which the JS build composes
#     a component's WIT from), dist/ (incl. the build pipeline) and the generated types/.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
fail() { echo "::error::sdk-package-check: $*" >&2; exit 1; }

just sdk-stage-wit

canonical="$(cd crates/boatramp-handlers/wit && find . -type f | sed 's#^\./##' | sort)"
[[ -n "$canonical" ]] || fail "no canonical WIT files found"

# ---- 1b. lockstep version: the npm package tracks the workspace version ------------------------
wsver="$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)"
npmver="$(python3 -c 'import json;print(json.load(open("packages/sdk/package.json"))["version"])')"
lockver="$(python3 -c 'import json;d=json.load(open("packages/sdk/package-lock.json"));print(d["version"], d["packages"][""]["version"])')"
[[ "$npmver" == "$wsver" && "$lockver" == "$wsver $wsver" ]] \
  || fail "@boatramp/sdk version ($npmver; lock: $lockver) != workspace $wsver (run just bump-version)"

for lock in examples/handlers/*-js/package-lock.json; do
  exver="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["packages"]["../../../packages/sdk"]["version"])' "$lock")"
  [[ "$exver" == "$wsver" ]] || fail "$lock records @boatramp/sdk $exver != workspace $wsver (run just bump-version)"
done

# ---- 2. cargo package --list ------------------------------------------------------------------
flags="$(just sdk-publish-flags boatramp-sdk)"
# shellcheck disable=SC2086 # $flags is exactly `--allow-dirty` (guarded)
list="$(cargo package -p boatramp-sdk --list $flags)"
got_wit="$(grep '^wit/' <<<"$list" | sed 's#^wit/##' | sort)"
[[ "$got_wit" == "$canonical" ]] || {
  diff <(echo "$canonical") <(echo "$got_wit") >&2 || true
  fail "packaged wit/ differs from crates/boatramp-handlers/wit (left: canonical, right: packaged)"
}
want_sdk_wit="$(git ls-files crates/boatramp-sdk/sdk-wit | sed 's#^crates/boatramp-sdk/##' | sort)"
got_sdk_wit="$(grep '^sdk-wit/' <<<"$list" | sort)"
[[ "$got_sdk_wit" == "$want_sdk_wit" ]] || fail "packaged sdk-wit/ differs from the committed sdk-wit/"
stray="$(grep -vE '^(wit/|sdk-wit/|src/)' <<<"$list" \
  | grep -vxE '\.cargo_vcs_info\.json|Cargo\.lock|Cargo\.toml|Cargo\.toml\.orig|README\.md|build\.rs' || true)"
[[ -z "$stray" ]] || fail "unexpected files in the boatramp-sdk package: $stray"
echo "cargo package --list: wit/ ($(wc -l <<<"$got_wit") files) + sdk-wit/ + src/ — OK"

# ---- 3. isolated wasm32-wasip2 build of the packaged crate -------------------------------------
pkgdir="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')/package"
ver="$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)"
# shellcheck disable=SC2086
# The SDK's in-repo dependencies (incl. the dev-dependency boatramp-types) are packaged together (cargo resolves them from this set, not
# crates.io — a version this release publishes alongside the SDK is not on the registry yet).
cargo package -p boatramp-types -p boatramp-connect-frame -p boatramp-sdk-macros -p boatramp-sdk --no-verify $flags >/dev/null
iso="$(mktemp -d)"
trap 'rm -rf "$iso"' EXIT
tar xzf "$pkgdir/boatramp-sdk-$ver.crate" -C "$iso"
tar xzf "$pkgdir/boatramp-sdk-macros-$ver.crate" -C "$iso"
tar xzf "$pkgdir/boatramp-connect-frame-$ver.crate" -C "$iso"
tar xzf "$pkgdir/boatramp-types-$ver.crate" -C "$iso"
[[ ! -e "$iso/boatramp-handlers" ]] || fail "isolation broken: a neighbour exists"
(
  cd "$iso/boatramp-sdk-$ver"
  CARGO_TARGET_DIR="$iso/target" cargo build --target wasm32-wasip2 \
    --config "patch.crates-io.boatramp-sdk-macros.path=\"$iso/boatramp-sdk-macros-$ver\"" \
    --config "patch.crates-io.boatramp-connect-frame.path=\"$iso/boatramp-connect-frame-$ver\"" \
    --config "patch.crates-io.boatramp-types.path=\"$iso/boatramp-types-$ver\""
)
echo "packaged boatramp-sdk builds in isolation for wasm32-wasip2 — OK"

# ---- 3b. boatramp-sdk-build (host build.rs helper): contents + an isolated verify build -----------
build_list="$(cargo package -p boatramp-sdk-build --list)"
build_stray="$(grep -vE '^src/' <<<"$build_list" \
  | grep -vxE '\.cargo_vcs_info\.json|Cargo\.lock|Cargo\.toml|Cargo\.toml\.orig|README\.md' || true)"
[[ -z "$build_stray" ]] || fail "unexpected files in the boatramp-sdk-build package: $build_stray"
grep -qx 'src/lib.rs' <<<"$build_list" || fail "boatramp-sdk-build package has no src/lib.rs"
# `cargo package` (with verify) builds the packaged crate from its tarball alone (no internal deps).
cargo package -q -p boatramp-sdk-build >/dev/null
echo "packaged boatramp-sdk-build: contents + isolated verify build — OK"

# ---- 4. npm ------------------------------------------------------------------------------------
(
  cd packages/sdk
  npm ci --no-audit --no-fund
  npm test
  npm pack --dry-run --json 2>/dev/null >"$iso/pack.json"
)
# The JS SDK examples type-check against the built package (strict, no skipLibCheck: the published
# .d.ts files must not leak host-only module types).
for ex in examples/handlers/*-js; do
  (cd "$ex" && npm ci --no-audit --no-fund >/dev/null && ../../../packages/sdk/node_modules/.bin/tsc -p .) \
    || fail "$ex does not type-check against @boatramp/sdk"
done
echo "JS SDK examples type-check — OK"
sdk_wit="$(cd crates/boatramp-sdk/sdk-wit && git ls-files | sort)"
python3 - "$iso/pack.json" "$canonical" "$sdk_wit" <<'PY'
import json, sys
files = [f["path"] for f in json.load(open(sys.argv[1]))[0]["files"]]
canonical = sorted(sys.argv[2].split("\n"))
wit = sorted(p[len("wit/"):] for p in files if p.startswith("wit/"))
if wit != canonical:
    sys.exit(f"npm pack wit/ differs from canonical: missing={set(canonical)-set(wit)} extra={set(wit)-set(canonical)}")
want_sdk_wit = sorted(sys.argv[3].split("\n"))
sdk_wit = sorted(p[len("sdk-wit/"):] for p in files if p.startswith("sdk-wit/"))
if sdk_wit != want_sdk_wit:
    sys.exit(f"npm pack sdk-wit/ differs from crates/boatramp-sdk/sdk-wit: missing={set(want_sdk_wit)-set(sdk_wit)} extra={set(sdk_wit)-set(want_sdk_wit)}")
for need in ("dist/index.js", "dist/index.d.ts", "dist/manifest.js", "dist/sql.js", "dist/orm/index.js",
             "dist/orm/columns.js", "dist/build/index.js", "dist/build/cli.js", "dist/build/probe-runner.js",
             "dist/build/probe-hooks.js", "types/all.d.ts", "dist/migrate.js", "dist/kv/index.js",
             "dist/blob/index.js", "dist/messaging/index.js", "dist/http/index.js", "dist/email.js",
             "dist/invoke.js", "dist/graphql.js", "dist/consumer.js", "dist/run.js", "dist/session.js",
             "dist/session-entry.js", "dist/tcp/index.js", "dist/tcp-entry.js", "dist/io.js",
             "dist/dns/index.js", "dist/secrets.js", "dist/sealed-state.js", "dist/capability.js",
             "dist/blob-upload.js", "dist/admin.js", "dist/egress.js", "dist/tenancy.js",
             "dist/target-context.js", "dist/secret.js", "dist/tenant.js"):
    if need not in files:
        sys.exit(f"npm pack is missing {need}")
if not any(p.startswith("types/interfaces/boatramp-handlers-") for p in files):
    sys.exit("npm pack carries no generated boatramp:handlers typings")
stray = [p for p in files if not p.split("/")[0] in ("wit", "sdk-wit", "dist", "types") and p not in ("package.json", "README.md")]
if stray:
    sys.exit(f"npm pack carries unexpected files: {stray}")
print(f"npm pack: {len(files)} files, wit/ ({len(wit)}) + sdk-wit/ ({len(sdk_wit)}) + dist/ + types/ — OK")
PY
echo "SDK PACKAGE CHECK OK"
