#!/usr/bin/env bash
# Regression check (Linux container) for JS builds on a host whose account home is READ-ONLY — the
# CI pool runners' shape (runs 50266024820 / 50493796683): componentize-js spawns wizer with a
# REPLACED environment, so wasmtime resolves its cache root from the passwd home, and the build
# died with `failed to create cache directory: <home>/.cache/wasmtime`.
#
# Builds a Linux `boatramp` (cargo-zigbuild, the docker host's arch), then inside `node:24-slim`, as
# a user whose passwd home is a 0555 directory, runs `boatramp function build` on the JS template
# through the REAL jco/componentize-js/wizer path twice:
#   1. the template with its own node_modules (npm's wizer prebuilt), HOME/XDG_CACHE_HOME exported;
#   2. the CI shape: no node_modules (the `npx` fallback) + BOATRAMP_JCO_WIZER_BIN, HOME read-only.
# Both must build. Needs docker + network (npm). Usage: scripts/wizer-ro-home-check.sh
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
cd "$root"
case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
  x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
  *) echo "unsupported docker arch" >&2; exit 1 ;;
esac
cargo zigbuild --target "$target" -p boatramp --no-default-features --features fs
work="$root/target/wizer-ro-home-check"
rm -rf "$work" && mkdir -p "$work"
cp "target/$target/debug/boatramp" "$work/boatramp"
for p in withdeps npx; do
  mkdir -p "$work/$p"
  cp -R crates/boatramp/templates/js/handler.js crates/boatramp/templates/js/wit "$work/$p/"
  sed "s/BOATRAMP_FUNCTION_NAME/$p/g" crates/boatramp/templates/js/package.json.tmpl >"$work/$p/package.json"
done
cat >"$work/run.sh" <<'IN'
set -euo pipefail
(cd /w/withdeps && npm install --no-audit --no-fund --silent >/dev/null 2>&1)
mkdir -p /rohome && chmod 555 /rohome
useradd -M -d /rohome -s /bin/bash u
chown -R u /w/withdeps /w/npx
wz="$(ls /w/withdeps/node_modules/@bytecodealliance/wizer-linux-*/wizer)"
su u -s /bin/bash -c "export HOME=/tmp/h XDG_CACHE_HOME=/tmp/xdg; mkdir -p \$HOME \$XDG_CACHE_HOME; /w/boatramp function build --dir /w/withdeps"
su u -s /bin/bash -c "export HOME=/rohome npm_config_cache=/tmp/npmc BOATRAMP_JCO_WIZER_BIN=$wz; /w/boatramp function build --dir /w/npx"
test -s /w/withdeps/withdeps.wasm && test -s /w/npx/npx.wasm
echo "WIZER RO-HOME CHECK OK"
IN
docker run --rm -v "$work:/w" node:24-slim bash /w/run.sh
