#!/usr/bin/env bash
# Connect / gRPC-web codegen (PLAN-connect-grpc §9 / IU-5). Compiles the `.proto` under `proto/`
# into the VENDORED/committed code: the Rust clients + SDK services through `boatramp-sdk-build`
# (tools/connect-codegen drives the crate; pure Rust, no protoc), and the Web/TypeScript connect-es
# client. Reproducible: the exact-pinned codegen crates (tools/connect-codegen/Cargo.lock) and
# `@bufbuild/protoc-gen-es` (clients/ts/package-lock.json) + the Nix-pinned `buf` / rustfmt ⇒
# identical bytes.
#
# Run via `just codegen` (which wraps this in `nix develop` so buf + rustfmt are the pinned ones).
set -euo pipefail

# Resolve the repo root from this script's location (scripts/..).
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== Rust clients + SDK services (boatramp-sdk-build) =="
# `--manifest-path` keeps the codegen tool in its own workspace so it never enters the normal build.
cargo run --quiet --manifest-path tools/connect-codegen/Cargo.toml

echo "== Web/TypeScript client codegen (buf + protoc-gen-es) =="
# Restore the exact-pinned codegen plugin, then run buf with it on PATH. `npm ci` is reproducible
# (installs exactly the committed package-lock.json).
npm --prefix clients/ts ci --no-audit --no-fund
PATH="$ROOT/clients/ts/node_modules/.bin:$PATH" buf generate proto --template proto/buf.gen.yaml

echo "== typecheck the generated Web/TS client =="
( cd clients/ts && node_modules/.bin/tsc --noEmit )

echo "codegen done — review + commit:"
echo "  examples/connect-clients/src/generated/*.rs   (Rust client)"
echo "  clients/ts/generated/**/*_pb.ts               (Web/TS connect-es client)"
echo "  examples/connect-services/src/generated/*.rs  (Rust SDK services: traits + serve macros)"
echo "  examples/handlers/connect-js/src/gen/**       (JS SDK services: protobuf-es descriptors)"
