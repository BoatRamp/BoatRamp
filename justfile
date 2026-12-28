# boatramp — common developer tasks. Run `just` to list them.
# https://just.systems

set shell := ["bash", "-cu"]

# Show available recipes.
default:
    @just --list

# Build the workspace (filesystem backend).
build:
    cargo build --workspace

# Build everything, including the S3 backend.
build-all:
    cargo build --workspace --all-features

# Run the HTTP server (filesystem backend).
serve addr="127.0.0.1:8080" data_dir="./data":
    cargo run -- serve --addr {{ addr }} --data-dir {{ data_dir }}

# Run any subcommand, e.g. `just run deployments --site my-site`.
run *args:
    cargo run -- {{ args }}

# Rebuild and restart the server on changes.
watch:
    cargo watch -x 'run -- serve'

# Format Rust, Nix and TOML.
fmt:
    cargo fmt --all
    taplo fmt
    nixfmt flake.nix

# Lint with clippy (default features and all features), denying warnings.
lint:
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Regenerate the VENDORED/committed Connect / gRPC-web CLIENTS from `proto/` (PLAN-connect-grpc §9
# / IU-5): the Rust client (prost + a typed client per service) and the Web/TypeScript connect-es
# client. Runs inside `nix develop` so protoc + buf + the toolchain are the pinned ones — the output
# is reproducible (generate twice ⇒ identical bytes) and committed, so the normal build never runs
# codegen. Review + commit `examples/connect-clients/src/generated/*.rs` and
# `clients/ts/generated/**/*_pb.ts` afterwards.
codegen:
    nix develop --command bash scripts/connect-codegen.sh

# Run the test suite.
test:
    cargo nextest run --workspace

# Run the full pre-commit hook suite against all files.
check:
    pre-commit run --all-files

# Audit dependencies for advisories, bans and license issues.
deny:
    cargo deny check

# Start a local MinIO (S3-compatible) server for backend testing.
# Console at http://localhost:9001 (default creds minioadmin / minioadmin).
minio data_dir="./.minio":
    mkdir -p {{ data_dir }}
    minio server {{ data_dir }} --address 127.0.0.1:9000 --console-address 127.0.0.1:9001

# Run the GCS backend round-trip against a `fake-gcs-server` emulator (Docker).
# Boots the emulator with a pre-created `boatramp` bucket, then runs the env-gated
# `gcs_emulator` seam. The `gcs` feature toolchain is needed.
gcs-emulator bucket="boatramp":
    #!/usr/bin/env bash
    set -euo pipefail
    docker run -d --name boatramp-fakegcs -p 4443:4443 \
      fsouza/fake-gcs-server -scheme http -public-host localhost:4443 >/dev/null
    trap 'docker rm -f boatramp-fakegcs >/dev/null' EXIT
    sleep 2
    curl -fsS -X POST "http://localhost:4443/storage/v1/b?project=test" \
      -H 'Content-Type: application/json' --data '{"name":"{{ bucket }}"}' >/dev/null
    BOATRAMP_TEST_GCS_ENDPOINT=http://localhost:4443 BOATRAMP_TEST_GCS_BUCKET={{ bucket }} \
      cargo test -p boatramp-storage --features gcs --test gcs_emulator -- --nocapture

# Run the Azure Blob backend round-trip against an Azurite emulator (Docker).
# Boots Azurite, creates the container via the Azure CLI against the well-known
# devstoreaccount1, then runs the env-gated `azure_emulator` seam.
azure-emulator container="boatramp":
    #!/usr/bin/env bash
    set -euo pipefail
    docker run -d --name boatramp-azurite -p 10000:10000 \
      mcr.microsoft.com/azure-storage/azurite azurite-blob --blobHost 0.0.0.0 >/dev/null
    trap 'docker rm -f boatramp-azurite >/dev/null' EXIT
    sleep 2
    CONN='DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;'
    az storage container create --name {{ container }} --connection-string "$CONN" >/dev/null
    BOATRAMP_TEST_AZURE_CONTAINER={{ container }} \
      cargo test -p boatramp-storage --features azure --test azure_emulator -- --nocapture

# Start a local sqld (libsql server) for the `sql` backend test. Serves
# the hrana/HTTP protocol; runs in the foreground (Ctrl-C to stop). Namespaces
# are enabled (the per-site isolation model — one namespace per site) with the
# admin API on `admin_addr` for namespace creation.
sqld data_dir="./.sqld" port="8080" admin_port="9090":
    @echo "sqld on http://localhost:{{ port }} (admin http://localhost:{{ admin_port }}) — run the libsql tests with:"
    @# Use the `localhost` hostname (not 127.0.0.1): with namespaces enabled sqld
    @# routes by the Host subdomain, and a bare `localhost` falls back to the
    @# `default` namespace while `<ns>.localhost` resolves to loopback for the
    @# per-site factory test (you can't subdomain a bare IP).
    @echo "  BOATRAMP_TEST_LIBSQL_URL=http://localhost:{{ port }} \\"
    @echo "  BOATRAMP_TEST_LIBSQL_ADMIN_URL=http://localhost:{{ admin_port }} \\"
    @echo "    cargo test -p boatramp-storage --features sql --test sql_libsql"
    sqld -d "{{ data_dir }}" --http-listen-addr 127.0.0.1:{{ port }} \
      --admin-listen-addr 127.0.0.1:{{ admin_port }} --enable-namespaces

# Start a throwaway PostgreSQL in Docker for the external (bring-your-own) SQL
# backend test. Runs in the foreground (Ctrl-C to stop; the container is removed
# on exit). Prints the URL to run the live round-trip with.
pg port="5432":
    @echo "postgres on localhost:{{ port }} — run the external-SQL test with:"
    @echo "  BOATRAMP_TEST_PG_URL=postgres://boatramp:boatramp@localhost:{{ port }}/boatramp \\"
    @echo "    cargo test -p boatramp-storage --features sql-postgres --test sql_sqlx_live -- --nocapture"
    docker run --rm --name boatramp-pg -p {{ port }}:5432 \
      -e POSTGRES_USER=boatramp -e POSTGRES_PASSWORD=boatramp -e POSTGRES_DB=boatramp \
      postgres:16-alpine

# Start a throwaway MySQL in Docker for the external (bring-your-own) SQL backend
# test. Runs in the foreground (Ctrl-C to stop; the container is removed on exit).
mysql port="3306":
    @echo "mysql on localhost:{{ port }} — run the external-SQL test with:"
    @echo "  BOATRAMP_TEST_MYSQL_URL=mysql://boatramp:boatramp@localhost:{{ port }}/boatramp \\"
    @echo "    cargo test -p boatramp-storage --features sql-mysql --test sql_sqlx_live -- --nocapture"
    docker run --rm --name boatramp-mysql -p {{ port }}:3306 \
      -e MYSQL_USER=boatramp -e MYSQL_PASSWORD=boatramp -e MYSQL_DATABASE=boatramp \
      -e MYSQL_ROOT_PASSWORD=boatramp \
      mysql:8

# Build the embedded web console (Wasm SPA) into crates/boatramp-console/dist,
# which the `console`-featured server binary bakes in (via build.rs). Needs
# trunk + tailwindcss + the wasm32-unknown-unknown target (all in `nix develop`).
# Run this before building/serving with `--features console`.
console:
    cd crates/boatramp-console && trunk build --release

# Rebuild the committed WebAssembly example fixtures the `boatramp-handlers`
# engine tests load (`crates/boatramp-handlers/tests/fixtures/*.wasm`). Compiles
# each guest under `examples/handlers/*` to a `wasi:http` component and copies it
# into place. Needs the `wasm32-wasip2` target (in `nix develop`). Run after
# changing an example guest or a host WIT interface one links against.
build-fixtures:
    #!/usr/bin/env bash
    set -euo pipefail
    dest="crates/boatramp-handlers/tests/fixtures"
    for name in http-200 sql-respond-trap session-echo session-greet session-imap-bridge tcp-echo tcp-spin graphql-accounts graphql-reviews graphql-agent; do
      echo "== building $name =="
      ( cd "examples/handlers/$name" && cargo build --release --target wasm32-wasip2 )
      # The crate emits boatramp_example_<name-with-underscores>.wasm; the fixture
      # keeps the example's hyphenated name.
      out="boatramp_example_${name//-/_}"
      cp "examples/handlers/$name/target/wasm32-wasip2/release/${out}.wasm" "$dest/$name.wasm"
      echo "   -> $dest/$name.wasm"
    done
    # The guests written on the handler SDK (`boatramp-sdk`) go through `boatramp function build`,
    # exactly as a user's would: it checks every `#[handler]` / `#[consumer]` is registered and
    # stamps the `requires` derived from what the component uses (the fixtures carry that stamp).
    sdk_build() {
      echo "== building $1 (boatramp function build) =="
      out="$(BOATRAMP_OUTPUT_FORMAT=json cargo run -q -p boatramp --no-default-features --features fs -- \
        function build --dir "examples/handlers/$1" | sed -n 's/^  "component": "\(.*\)",$/\1/p')"
      cp "$out" "$2/$1.wasm"
      echo "   -> $2/$1.wasm"
    }
    for name in sql-counter sql-named orders kv-counter event-consumer invoke-caller graphql-run-caller \
      session-echo-sdk session-imap-bridge-sdk tcp-echo-sdk dns-publish-writer-sdk run-emitter \
      graphql-accounts-sdk graphql-reviews-sdk graphql-guarded-sdk triggers-sdk; do
      sdk_build "$name" "$dest"
    done
    # The Connect services on the SDK (`connect`, the generated traits + `serve_*!` from
    # examples/connect-services) the boatramp-server Connect live gates serve beside the raw ABI
    # fixtures. Copied into the SERVER fixtures dir.
    for name in connect-greeter-sdk connect-ticker-sdk connect-greeter-build; do
      sdk_build "$name" "crates/boatramp-server/tests/fixtures"
    done
    # The compose edge/plugin components the `boatramp compose` test loads.
    cdest="crates/boatramp/tests/fixtures"
    for name in edge plugin; do
      echo "== building compose-$name =="
      ( cd "examples/compose/$name" && cargo build --release --target wasm32-wasip2 )
      cp "examples/compose/$name/target/wasm32-wasip2/release/boatramp_compose_${name}.wasm" "$cdest/compose-$name.wasm"
      echo "   -> $cdest/compose-$name.wasm"
    done
    # The migration-function guest the `boatramp-node` function-step live gate loads (SDK `migrate` +
    # `sql`). Copied into the NODE fixtures dir (not handlers).
    sdk_build migrate-fn "crates/boatramp-node/tests/fixtures"
    # The guest-mediated stream authorizer the `boatramp-server` stream-authz + host-authority-header
    # gates load. Copied into the SERVER fixtures dir.
    echo "== building stream-authz =="
    ( cd "examples/handlers/stream-authz" && cargo build --release --target wasm32-wasip2 )
    cp "examples/handlers/stream-authz/target/wasm32-wasip2/release/boatramp_example_stream_authz.wasm" \
       "crates/boatramp-server/tests/fixtures/stream-authz.wasm"
    echo "   -> crates/boatramp-server/tests/fixtures/stream-authz.wasm"
    # The loopback self-call guest the server self-egress re-entrancy/recursion gates load.
    echo "== building self-call =="
    ( cd "examples/handlers/self-call" && cargo build --release --target wasm32-wasip2 )
    cp "examples/handlers/self-call/target/wasm32-wasip2/release/boatramp_example_self_call.wasm" \
       "crates/boatramp-server/tests/fixtures/self-call.wasm"
    echo "   -> crates/boatramp-server/tests/fixtures/self-call.wasm"
    echo "fixtures rebuilt"

# Run the ACME DNS-01 wildcard-cert end-to-end test against a local Pebble CA.
# The test spawns `pebble` + `pebble-challtestsrv` (>= 2.10.0, provided by `nix
# develop`), mints a throwaway CA, and drives a real `*.deploy.test` wildcard
# issuance — the regression gate for the tokenless `dns-persist-01` challenge.
# No longer `--ignored` (it is a real success-marker gate); it skips cleanly if
# the pebble binaries are not on PATH.
acme-dns-e2e:
    cargo test -p boatramp-acme --features acme --test pebble_dns01 -- --nocapture

# The Rust template round-trip (PLAN-first-party-ergonomic-sdk P5): `function init` (the SDK
# template, against this checkout's SDK) → `function build` → deploy + invoke + serve a site route
# on a real node (crates/boatramp/tests/function_roundtrip_live.rs; the wasm32-wasip2 target is in
# `nix develop`). CI runs it in `live gate (function-roundtrip)`.
function-roundtrip:
    cargo test -p boatramp --features handlers function::tests::harness_runs_a_component_and_asserts
    cargo test -p boatramp --no-default-features --features fs,slatedb,handlers --test function_roundtrip_live rust_template -- --include-ignored --nocapture

# The JS/TS template round-trip: `function init --lang js` → `npm install` → `function build` (the
# @boatramp/sdk pipeline: StarlingMonkey via the package's pinned jco) → deploy + serve on a real
# node. Needs `node` (nix develop) + network for npm.
function-roundtrip-js:
    cargo test -p boatramp --no-default-features --features fs,slatedb,handlers --test function_roundtrip_live js_template -- --include-ignored --nocapture

# FA-7 Python round-trip: scaffold the Python template + componentize it with
# `componentize-py` (via `uvx`, needs `uv` from `nix develop` + network).
function-roundtrip-py:
    cargo test -p boatramp function::tests::init_then_build_python -- --ignored --nocapture

# Remove build artifacts.
clean:
    cargo clean

# ---- fly.io docs deployment (docs.boatramp.dev) -------------------------------

# Publish the docs to the live boatramp instance + purge the Cloudflare cache.
# Content-only (no image rebuild). Needs `boatramp` on PATH and BOATRAMP_TOKEN in
# the env; CF_ZONE_ID + CF_PURGE_TOKEN enable the purge (skipped if unset).
#
# NOTE: as of the `deploy-docs` job in `.github/workflows/release.yml`, the live
# docs are published AUTOMATICALLY at the end of every `vX.Y.Z` release (and can be
# re-run on demand via that workflow's `deploy_docs` dispatch). This recipe is now
# just the LOCAL/manual escape hatch — the release pipeline is the source of truth.
deploy-docs server="https://docs.boatramp.dev" site="docs":
    #!/usr/bin/env bash
    set -euo pipefail
    mdbook build docs
    boatramp sync docs/book --server "{{ server }}" --site "{{ site }}"
    # docs.boatramp.dev is DNS-only (grey cloud) today, so there is no Cloudflare
    # edge cache to purge and this step is a no-op; it only matters once the record
    # is orange-clouded (`boatramp dns configure-domain … --proxied`). Best-effort
    # regardless: a missing/expired CF token must never fail an otherwise-successful
    # deploy (the docs are already served from the fly origin).
    if [ -n "${CF_ZONE_ID:-}" ] && [ -n "${CF_PURGE_TOKEN:-}" ]; then
      echo "purging Cloudflare cache…"
      code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
        "https://api.cloudflare.com/client/v4/zones/${CF_ZONE_ID}/purge_cache" \
        -H "Authorization: Bearer ${CF_PURGE_TOKEN}" -H "Content-Type: application/json" \
        --data '{"purge_everything":true}' || echo 000)
      if [ "$code" = 200 ]; then
        echo "  purged"
      else
        echo "  warn: cache purge returned HTTP $code (non-fatal; docs served from the fly origin)"
      fi
    else
      echo "CF_ZONE_ID/CF_PURGE_TOKEN unset — skipping cache purge (docs is DNS-only)"
    fi

# Build the base image via Nix + deploy it to the fly app (rare — only when the
# boatramp binary changes; docs content uses `deploy-docs`). Linux-only
# (dockerTools). Needs flyctl + skopeo + FLY_API_TOKEN.
fly-image app="boatramp-docs" tag="latest":
    #!/usr/bin/env bash
    set -euo pipefail
    nix build .#container --out-link image.tar.gz
    skopeo copy docker-archive:image.tar.gz \
      "docker://registry.fly.io/{{ app }}:{{ tag }}" --dest-creds "x:${FLY_API_TOKEN}"
    fly deploy --app "{{ app }}" --image "registry.fly.io/{{ app }}:{{ tag }}"

# ---- crates.io release --------------------------------------------------------

# Bump the whole workspace to VERSION in one shot: the `[workspace.package]`
# version every crate inherits, the internal `[workspace.dependencies]` path-dep
# pins (which cargo requires for publishing and cargo-deny requires be non-wildcard
# — so they must track the version, but Cargo has no way to auto-inherit them), the
# workspace-excluded console crate, and the lockfile. Run before tagging a release.
bump-version version:
    #!/usr/bin/env bash
    set -euo pipefail
    v="{{ version }}"
    [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] || { echo "not a semver: $v" >&2; exit 1; }
    # The single `[workspace.package]` version line (the only bare `version = "..."`
    # in the root manifest — the dep pins all end in ` }`).
    perl -i -pe 's/^version = "[^"]*"$/version = "'"$v"'"/' Cargo.toml
    # The internal path-dep pins, anchored on the boatramp path so no external dep
    # is touched.
    perl -i -pe 's/(boatramp-[a-z0-9-]+ = \{ path = "crates\/boatramp-[a-z0-9-]+", )version = "[^"]*"( \})/${1}version = "'"$v"'"${2}/' Cargo.toml
    # Member crates that pin an internal dep DIRECTLY (a relative `../boatramp-*` path with its
    # own version — e.g. boatramp-overlay-client's feature-selected boatramp-overlay) rather than
    # through [workspace.dependencies]. Anchored on the `../boatramp-*` relative path so no external
    # dep is touched, and tolerant of a trailing `, default-features = …, features = [ …` on the line.
    for m in crates/*/Cargo.toml; do
      perl -i -pe 's/(boatramp-[a-z0-9-]+ = \{ path = "\.\.\/boatramp-[a-z0-9-]+", )version = "[^"]*"/${1}version = "'"$v"'"/g' "$m"
    done
    # The workspace-excluded console crate (its own manifest + lockfile).
    perl -i -pe 's/^version = "[^"]*"$/version = "'"$v"'"/' crates/boatramp-console/Cargo.toml
    # The README's install pins (`cargo install boatramp@X`, `nix run …/vX`,
    # `git checkout vX`) — kept in lockstep so the CI version-pin tripwire passes.
    perl -i -pe 's/(boatramp\@)[0-9]+\.[0-9]+\.[0-9]+/${1}'"$v"'/; s/(BoatRamp\/v)[0-9]+\.[0-9]+\.[0-9]+/${1}'"$v"'/; s/(checkout v)[0-9]+\.[0-9]+\.[0-9]+/${1}'"$v"'/' README.md
    # The npm half of the SDK (@boatramp/sdk) is version-locked to the workspace: package.json +
    # its package-lock.json root entries (sdk-package-check asserts they match).
    perl -0pi -e 's/("name": "\@boatramp\/sdk",\s*"version": ")[^"]*"/${1}'"$v"'"/g' packages/sdk/package.json packages/sdk/package-lock.json
    # The JS SDK examples link the in-repo package (`file:`); their lockfiles record its version.
    perl -0pi -e 's/("name": "\@boatramp\/sdk",\s*"version": ")[^"]*"/${1}'"$v"'"/g' examples/handlers/*-js/package-lock.json
    # The Rust SDK examples (workspace-excluded, built with `--locked` in CI) lock the in-repo
    # boatramp-sdk / boatramp-sdk-macros path deps by version too.
    # (…and the in-repo boatramp-connect-frame / -connect-client the SDK pulls in.)
    perl -0pi -e 's/(name = "boatramp-(?:sdk|sdk-macros|sdk-build|connect-frame|connect-client)"\nversion = ")[^"]*"/${1}'"$v"'"/g' examples/handlers/*/Cargo.lock examples/*/Cargo.lock
    # The codegen tool (its own workspace) locks the in-repo boatramp-sdk-build path dep by version.
    perl -0pi -e 's/(name = "boatramp-sdk-build"\nversion = ")[^"]*"/${1}'"$v"'"/g' tools/connect-codegen/Cargo.lock
    # Refresh the lockfiles' workspace-member versions.
    cargo update --workspace
    ( cd crates/boatramp-console && cargo update --workspace )
    echo "bumped workspace to $v"

# The workspace crates in dependency (publish) order — leaf crates first, so each
# crate's internal deps are already on crates.io by the time it publishes.
# Hand-maintained, but GATED: `node scripts/check-crate-order.mjs` (merge CI + release preflight)
# fails on a missing / extra / misordered crate. Run it locally: `just check-crate-order`.
crate_order := "boatramp-http boatramp-types boatramp-connect-frame boatramp-sdk-macros boatramp-sdk boatramp-sdk-build boatramp-connect-client boatramp-rpktls boatramp-acme boatramp-cwt boatramp-core boatramp-storage boatramp-overlay-proto boatramp-overlay boatramp-overlay-client boatramp-overlay-tunnel boatramp-cloudflare boatramp-firecracker boatramp-guestlog boatramp-container boatramp-docker boatramp-vz boatramp-k8s boatramp-mcp boatramp-cluster boatramp-handlers boatramp-signer boatramp-server boatramp-db-relay boatramp-node boatramp"

# Stage the canonical host WIT into the SDK packages (PLAN-first-party-ergonomic-sdk D2): the SDK's
# `wit/` is gitignored and never committed, so the release path copies it FRESH (rm + cp, never
# trusting an existing copy) right before packaging. `publish` / `publish-dry` call this first; the
# Cargo `include` / npm `files` lists force the gitignored copy into the published artifact.
sdk-stage-wit:
    rm -rf crates/boatramp-sdk/wit && cp -R crates/boatramp-handlers/wit crates/boatramp-sdk/wit
    rm -rf packages/sdk/wit && cp -R crates/boatramp-handlers/wit packages/sdk/wit
    rm -rf packages/sdk/sdk-wit && cp -R crates/boatramp-sdk/sdk-wit packages/sdk/sdk-wit

# The SDK packages are self-contained as published (D2): package-content checks for the crate and the
# npm tarball + an isolated wasm32-wasip2 build of the packaged crate. The CI `sdk-package` job.
sdk-package-check:
    scripts/sdk-package-check.sh

# JS builds on a host whose account home is read-only (the CI pool runners' shape), through the real
# jco/componentize-js/wizer path in a Linux container. Needs docker + network.
wizer-ro-home-check:
    scripts/wizer-ro-home-check.sh

# Extra `cargo publish` flags for one crate. `boatramp-sdk` packages its GITIGNORED, freshly staged
# `wit/` (D2) through Cargo `include`; cargo counts an included-but-uncommitted file as "dirty" and
# refuses without `--allow-dirty` (spike e, crates/boatramp-sdk/SPIKES.md). So, for that one crate,
# first PROVE the only uncommitted content is the staged copy — nothing tracked or untracked under
# crates/boatramp-sdk may differ from HEAD, and wit/ must equal the canonical tree — then allow it.
# (The published `.cargo_vcs_info.json` then records `"dirty": true` for boatramp-sdk.)
sdk-publish-flags crate:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ "{{ crate }}" == "boatramp-sdk" ]] || exit 0
    if [[ -n "$(git status --porcelain -- crates/boatramp-sdk)" ]]; then
      echo "refusing: crates/boatramp-sdk has uncommitted changes besides the staged wit/:" >&2
      git status --porcelain -- crates/boatramp-sdk >&2
      exit 1
    fi
    diff -r crates/boatramp-handlers/wit crates/boatramp-sdk/wit >&2 \
      || { echo "refusing: crates/boatramp-sdk/wit differs from crates/boatramp-handlers/wit (run just sdk-stage-wit)" >&2; exit 1; }
    echo "--allow-dirty"

# Dry-run the release packaging of every workspace crate (no upload). `cargo` can't
# validate a dependent crate until its internal deps are actually on crates.io, so
# those are reported DEFERRED (not a failure — they're validated for real when
# published in order); only a genuine packaging problem is a FAIL. Safe anytime.
# Registry ownership preflight (the release `registry-preflight` job; no credentials): every crate
# in `crate_order` is owned by the release owner on crates.io or not there yet (claimed by the
# publish), every `@boatramp/*` npm package has only release-identity publishers, and the
# `crates-io` / `npm` environments require a reviewer and deploy only from `v*` tags.
registry-preflight: registry-preflight-names registry-preflight-environments

# The credential-free half of `registry-preflight`: crate and npm names, and every published
# `@boatramp/*` version's provenance. `--ignore-scripts`: the pinned guard deps have no install
# scripts, and none may ever run here.
registry-preflight-names:
    npm ci --prefix scripts/release-guard --no-audit --no-fund --silent --ignore-scripts
    # `--require-existing`: the release publishes by Trusted Publishing, which cannot create a crate,
    # so a crate new to crates.io fails HERE (before any approval), not mid-publish. Bootstrap it
    # first: docs/RELEASING.md "Adding a new crate".
    node scripts/release-registry-guard.mjs preflight-crates --require-existing {{ crate_order }}
    node scripts/release-registry-guard.mjs preflight-npm @boatramp @boatramp/sdk

# The publish environments still gate a release: required reviewers, deployments only from `v*`
# tags (docs/RELEASING.md step 0). Honours GITHUB_TOKEN for the API rate limit — the release job
# passes it to THIS recipe's step only (no npm install runs beside it).
registry-preflight-environments:
    node scripts/release-registry-guard.mjs preflight-environments BoatRamp/BoatRamp crates-io npm

# Per-crate clippy with each publishable crate's own default features and with
# `--no-default-features` (what a workspace `--all-features` build can't see). Nightly runs it on
# Linux; pass crate names to sweep a subset.
clippy-feature-sweep *crates:
    scripts/clippy-feature-sweep.sh {{ crates }}

# The static publish-order gate (no network): `crate_order` is complete and dependency-ordered.
check-crate-order:
    node --test scripts/check-crate-order.test.mjs
    node scripts/check-crate-order.mjs

publish-dry: sdk-stage-wit
    #!/usr/bin/env bash
    set -uo pipefail
    rc=0
    for c in {{ crate_order }}; do
      flags="$(just sdk-publish-flags "$c")" || { echo "FAIL     $c (SDK wit staging guard)"; rc=1; continue; }
      # shellcheck disable=SC2086 # $flags is empty or exactly `--allow-dirty`
      if out="$(cargo publish -p "$c" --dry-run --no-verify $flags 2>&1)"; then
        echo "OK       $c"
      elif grep -qE "no matching package named .boatramp-|failed to select a version for the requirement .boatramp-|depends on .boatramp-[a-z0-9-]+. with feature .* does not have that feature" <<<"$out"; then
        # An internal dep's new version isn't on crates.io yet — cargo can't resolve it in a
        # dry run against the registry, in one of three shapes: "no matching package" (the dep
        # crate is brand-new), "failed to select a version" (only older versions are indexed), or
        # "depends on <internal> with feature X but <internal> does not have that feature" (a NEW
        # feature this cycle — the workspace crate has it, but the older crates.io version resolved
        # in the dry run does not). All are the expected DEFERRED case, validated for real when the
        # crates publish in dependency order (the bumped version, with the feature, lands first).
        # The workspace feature build (`cargo check -p <crate> --features …`) + the CI feature-combo
        # jobs are the real gate for feature WIRING; this recipe only checks crates.io packaging.
        echo "DEFERRED $c (internal deps / new features not yet on crates.io)"
      else
        echo "FAIL     $c"; tail -5 <<<"$out"; rc=1
      fi
    done
    exit $rc

# Publish every workspace crate to crates.io, in dependency order. Runs ONLY from
# an exact `vX.Y.Z` tag matching the workspace version (the release discipline),
# and is resumable — a version already on crates.io is skipped ONLY when the release owner
# published it with byte-identical contents (scripts/release-registry-guard.mjs;
# anything else FAILS), so a rerun after a crates.io rate-limit stall picks up where it left off.
# Authenticate first: run
# `cargo login` locally, or set CARGO_REGISTRY_TOKEN (how the release CI job runs it).
publish:
    #!/usr/bin/env bash
    set -euo pipefail
    tag="$(git describe --exact-match --tags 2>/dev/null || true)"
    if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "refusing to publish: HEAD is not on a vX.Y.Z tag (got '${tag:-none}')." >&2
      echo "tag the release first, e.g.: git tag -a vX.Y.Z -m 'boatramp X.Y.Z' && git checkout vX.Y.Z" >&2
      exit 1
    fi
    ver="${tag#v}"
    wsver="$(grep -m1 '^version = ' Cargo.toml | cut -d'"' -f2)"
    if [[ "$ver" != "$wsver" ]]; then
      echo "refusing to publish: tag $tag does not match the workspace version $wsver." >&2
      exit 1
    fi
    # The SDK packages carry a COPY of the canonical host WIT (gitignored, never committed):
    # re-stage it fresh from this exact tag before anything is packaged (D2).
    just sdk-stage-wit
    # Every crate name is ours or still free (404 = claimed by this publish) BEFORE anything is
    # uploaded: a squatted name fails the release here, not halfway through. Under Trusted
    # Publishing (the release workflow sets BOATRAMP_TRUSTED_PUBLISHING=1) a crate must already exist:
    # an OIDC token cannot create one, so a new crate fails here, naming the bootstrap step.
    req=""
    if [[ "${BOATRAMP_TRUSTED_PUBLISHING:-}" == "1" ]]; then req="--require-existing"; fi
    # shellcheck disable=SC2086 # $req is empty or exactly `--require-existing`
    node scripts/release-registry-guard.mjs preflight-crates $req {{ crate_order }}
    for c in {{ crate_order }}; do
      flags="$(just sdk-publish-flags "$c")"
      # Package locally (reproducible from the tag) so the guard can compare bytes: an existing
      # version is skipped ONLY when the release owner published it AND its checksum equals this
      # package (an idempotent re-run); a foreign or different existing version FAILS — never a
      # silent skip that would leave `boatramp` linking someone else's crate.
      # shellcheck disable=SC2086 # $flags is empty or exactly `--allow-dirty`
      cargo package -q -p "$c" --no-verify $flags
      crate_file="${CARGO_TARGET_DIR:-target}/package/$c-$ver.crate"
      decision="$(node scripts/release-registry-guard.mjs crate "$c" "$ver" "$crate_file")"
      if [[ "$decision" == "skip" ]]; then
        echo "== skip $c@$ver (already on crates.io, ours, identical) =="
        continue
      fi
      [[ "$decision" == "publish" ]] || { echo "unexpected guard decision '$decision' for $c" >&2; exit 1; }
      # A short-lived (Trusted Publishing) token: the release workflow sets PUBLISH_TOKEN_DEADLINE
      # (unix seconds) a margin before the token expires. Never START an upload past it — stop with
      # exit 75 so the workflow mints a fresh token and re-runs this (resumable: everything already
      # published is skipped by the guard above).
      if [[ -n "${PUBLISH_TOKEN_DEADLINE:-}" ]] && (( $(date +%s) >= PUBLISH_TOKEN_DEADLINE )); then
        echo "== token window used up before $c@$ver: stopping for a fresh token (exit 75) ==" >&2
        exit 75
      fi
      echo "== publish $c@$ver =="
      # `--no-verify`: skip cargo's per-crate verify BUILD. That build re-compiles each packaged
      # crate from its tarball; done 24× in sequence it accumulates target artifacts until the
      # top-level `boatramp` crate (the whole dep tree: aws-sdk/wasmtime/slatedb/oxc) overflows the
      # runner disk ("No space left on device" — happened on the v0.55.0 publish). The build is
      # redundant here: the Release's `preflight` (test --all-features), the 5 `build` targets, and
      # the GHCR image builds all compile this exact tree, and `publish-dry` validates packaging —
      # so verification already happened before this job runs. Publishing is package + upload only.
      # shellcheck disable=SC2086 # $flags is empty or exactly `--allow-dirty`
      cargo publish -p "$c" --no-verify $flags
    done
    echo "published all workspace crates at $ver"
