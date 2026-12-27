{
  description = "boatramp — a self-hosted, streaming-first alternative to Vercel for publishing static sites";

  # Public binary cache: pull prebuilt boatramp instead of building from source.
  # Populated by CI (.github/workflows/cache.yml) and the boatramp.dev deploy.
  # Pulls are anonymous; only CI pushes (needs the CACHIX_AUTH_TOKEN secret).
  nixConfig = {
    extra-substituters = [ "https://boatramp.cachix.org" ];
    extra-trusted-public-keys = [
      "boatramp.cachix.org-1:ZEjT+bbyuOxBvWUF0xRKdf+UwnMdTlnXdWQJJbeLpS4="
    ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # MinIO (a dev-only, local S3 test double — see `just minio`) was dropped from
    # nixos-unstable when it was abandoned upstream, so it is pinned here to the last
    # nixpkgs rev that still packaged it. It is NOT in the build/release path — only
    # the devShell + the `just minio` recipe use it — so this pin never touches a
    # shipped artifact.
    nixpkgs-minio.url = "github:NixOS/nixpkgs/a799d3e3886da994fa307f817a6bc705ae538eeb";

    flake-parts.url = "github:hercules-ci/flake-parts";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    git-hooks = {
      url = "github:cachix/git-hooks.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # crane builds the web console's `buildTrunkPackage` output
    # (`nix build .#console`). Fetched via `git+https` (the git
    # protocol) rather than `github:` so it doesn't hit the rate-limited GitHub
    # API for ref resolution.
    crane.url = "git+https://github.com/ipetkov/crane";
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.git-hooks.flakeModule ];

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      perSystem =
        {
          config,
          self',
          pkgs,
          lib,
          system,
          ...
        }:
        let
          # The rust toolchain is described once, in ./rust-toolchain.toml, and
          # used both for the dev shell and for building the package so the
          # editor, CI and Nix all agree on the exact compiler.
          rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;

          rustPlatform = pkgs.makeRustPlatform {
            cargo = rustToolchain;
            rustc = rustToolchain;
          };

          # crane with our pinned toolchain (which carries the
          # wasm32-unknown-unknown target) — used for the web console's
          # `buildTrunkPackage` output.
          craneLib = (inputs.crane.mkLib pkgs).overrideToolchain rustToolchain;

          # Pebble pinned to >= 2.10.0. nixpkgs currently ships 2.6.0, but the ACME
          # DNS-01 regression gate (crates/boatramp-acme/tests/pebble_dns01.rs) needs
          # a CA that emits the tokenless `dns-persist-01` challenge, which Pebble
          # only started doing in v2.10.0 (mirroring Let's Encrypt / Google Trust
          # Services in production). On the old instant-acme (< 0.8.5) that tokenless
          # challenge fails to deserialize ("missing field `token`") and wrecks the
          # whole authorization; the gate proves the 0.8.5 bump tolerates it. Pebble
          # vendors its Go deps in-tree (`vendorHash = null`), so only the src hash
          # changes. `doCheck = false`: upstream's own Go test suite isn't our gate.
          pebble = pkgs.pebble.overrideAttrs (
            final: _prev: {
              version = "2.10.1";
              src = pkgs.fetchFromGitHub {
                owner = "letsencrypt";
                repo = "pebble";
                rev = "v${final.version}";
                hash = "sha256-O9lVC/GhbN3R7RuWZzr1kznbz0ffr+qdNSa/FpVTWzY=";
              };
              doCheck = false;
            }
          );

          # The wizer pre-initializer that ComponentizeJS runs inside `boatramp function build` for
          # JS — the EXACT npm prebuilt (`@bytecodealliance/wizer-linux-<arch>`) the pinned
          # componentize-js resolves (packages/sdk/package-lock.json), made runnable on NixOS.
          # npx installs that binary as a generic-Linux dynamically-linked ELF
          # (`/lib64/ld-linux-x86-64.so.2`), which NixOS refuses to start ("Could not start
          # dynamically linked executable … stub-ld"), so every JS build on a NixOS host — the CI
          # pool's `live gate (js-component-serve)` included — fails. autoPatchelf rewrites only the
          # interpreter + RPATH (same bytes otherwise, hash-pinned to npm's own integrity), and the
          # dev shell hands it to jco via `BOATRAMP_JCO_WIZER_BIN` (`jco componentize --wizer-bin`).
          # Linux only: on macOS npm's darwin prebuilt runs as-is. Bump the version + hashes together
          # with componentize-js (`jco_wizer_pin_matches_the_sdk_lockfile` fails on drift).
          jcoWizer =
            let
              version = "10.0.0";
              npmArch =
                {
                  x86_64-linux = {
                    arch = "x64";
                    hash = "sha512-fJtM1sy43FBMnp+xpapFX6U1YdTBKA/1T4CYfG/qeE8jn0SXk2EuiYoY/EnC2uyNy9hjTrvfdYO5n4MXW0EIdQ==";
                  };
                  aarch64-linux = {
                    arch = "arm64";
                    hash = "sha512-pGSfFWXzeTqHm6z1PtVaEn+7Fm3QGC8YnHrzBV4sQDVS3N1NwmuHZAc8kslmlFPNdu61ycEvdOsSgCny8JPQvg==";
                  };
                }
                .${system};
            in
            pkgs.stdenv.mkDerivation {
              pname = "jco-wizer";
              inherit version;
              src = pkgs.fetchurl {
                url = "https://registry.npmjs.org/@bytecodealliance/wizer-linux-${npmArch.arch}/-/wizer-linux-${npmArch.arch}-${version}.tgz";
                inherit (npmArch) hash;
              };
              sourceRoot = "package";
              nativeBuildInputs = [ pkgs.autoPatchelfHook ];
              # libgcc_s (the rest — libc/libm/libdl/libpthread — is glibc, in the stdenv).
              buildInputs = [ pkgs.stdenv.cc.cc.lib ];
              dontConfigure = true;
              dontBuild = true;
              installPhase = ''
                runHook preInstall
                install -Dm755 wizer "$out/bin/wizer"
                runHook postInstall
              '';
              doInstallCheck = true;
              installCheckPhase = ''
                "$out/bin/wizer" --version
              '';
            };

          # Args shared by the console's deps-only derivation and its Trunk
          # build. `--manifest-path` keeps `cargo` resolving the excluded console
          # + its `../boatramp-types` path dep in isolation (not the whole server
          # workspace, whose members pull in un-vendored deps like aws-config).
          consoleArgs = {
            pname = "boatramp-console";
            version = "0.1.0";
            src = lib.cleanSourceWith {
              src = ./.;
              filter =
                path: type:
                (craneLib.filterCargoSources path type) || (lib.hasInfix "/crates/boatramp-console/" path);
            };
            cargoLock = ./crates/boatramp-console/Cargo.lock;
            cargoToml = ./crates/boatramp-console/Cargo.toml;
            cargoExtraArgs = "--manifest-path crates/boatramp-console/Cargo.toml";
            doCheck = false; # app tests need a browser.
          };
          # Build the wasm dependency artifacts once, with crane's default cargo
          # command (NOT the Trunk override below — `trunk` isn't on the deps
          # build's PATH). Passing this explicitly stops `buildTrunkPackage` from
          # recomputing `cargoArtifacts` with the Trunk `buildPhaseCargoCommand`.
          consoleDeps = craneLib.buildDepsOnly (
            consoleArgs // { CARGO_BUILD_TARGET = "wasm32-unknown-unknown"; }
          );

          # ---- Web console SPA (also `nix build .#console`) ------------------
          # The Yew (CSR) SPA, built to wasm32 + bundled by Trunk via crane's
          # `buildTrunkPackage`. Defined here (not inline under `packages`) so
          # `mkBoatramp` can stage its `dist` into the binary — `console` is a
          # default cargo feature, so every boatramp build embeds it. The console
          # crate is excluded from the workspace (wasm32-only) but depends on
          # ../boatramp-types by path, so we build from the repo root with a
          # source filter that keeps cargo sources plus the whole console subtree.
          consolePackage = craneLib.buildTrunkPackage (
            consoleArgs
            // {
              cargoArtifacts = consoleDeps;
              # The Tailwind pre-build hook needs the CLI on PATH at build time.
              nativeBuildInputs = [ pkgs.tailwindcss ];
              # Version-match gotcha: this MUST equal the `wasm-bindgen` crate
              # pinned in the crate's Cargo.toml (=0.2.121).
              wasm-bindgen-cli = pkgs.wasm-bindgen-cli;

              # crane's default runs `trunk build crates/boatramp-console/index.html`
              # from the repo root. From there Trunk runs `cargo metadata` against
              # the *workspace* root and tries to resolve every member — including
              # server-only deps (aws-config, ...) that aren't in the console's
              # vendored lock — and it also misses the crate's own Trunk.toml (the
              # Tailwind hook). Running Trunk from inside the crate dir fixes both:
              # `cargo metadata` then targets the crate manifest (console +
              # boatramp-types only), exactly like the dev-shell `trunk build`.
              buildPhaseCargoCommand = ''
                local profileArgs=""
                if [[ "$CARGO_PROFILE" == "release" ]]; then
                  profileArgs="--release=true"
                fi
                # crane installs the prebuilt deps under ./target at the source
                # root; pin CARGO_TARGET_DIR to that absolute path so cargo reuses
                # them after we cd into the crate (it defaults to a relative
                # "target", which would resolve crate-locally and rebuild).
                export CARGO_TARGET_DIR="$PWD/target"
                pushd crates/boatramp-console >/dev/null
                trunk build $profileArgs index.html
                popd >/dev/null
              '';
              installPhaseCommand = ''
                cp -r crates/boatramp-console/dist $out
              '';
            }
          );

          # The default build (server + CLI, filesystem backend) needs no native
          # libraries. `pkg-config` is kept around for the optional `s3` backend;
          # on macOS `zig` cross-compiles the aarch64 guest `vminit` in the
          # boatramp-firecracker `build.rs` (Linux uses native `cc`).
          nativeBuildInputs = [
            pkgs.pkg-config
          ]
          ++ lib.optionals pkgs.stdenv.isDarwin [ pkgs.zig ];
          buildInputs = [ pkgs.openssl ];

          # Whole-workspace **clippy** as a flake check, built with crane so it
          # vendors the crates.io deps from `Cargo.lock` and runs **offline**
          # inside the `nix flake check` sandbox. The cachix/git-hooks `clippy`
          # hook can't do this: it shells out to `cargo` with no registry, so
          # deps like `argon2` fail to resolve (`offline mode … no matching
          # package`). Default features here (matching what the hook covered);
          # `--all-features` clippy stays an explicit CI step.
          # The whole-workspace source, shared by the glibc clippy check and the
          # crane-built musl derivations (clippy + static binary). Keep every
          # workspace file (build scripts read .sql/.ron/templates), but drop the
          # local `target/` and any `nix build` `result*` symlinks so a stray dev
          # build dir never bloats the store copy or leaks read-only artifacts into
          # the sandbox's cargo target dir.
          workspaceSrc = lib.cleanSourceWith {
            src = ./.;
            filter =
              path: type:
              let
                base = baseNameOf path;
              in
              (lib.cleanSourceFilter path type)
              && base != "target"
              && base != "result"
              && !(lib.hasPrefix "result-" base);
          };
          clippyArgs = {
            # The root Cargo.toml is a virtual workspace (no `[package]`), so name
            # the derivation explicitly (crane can't infer it).
            pname = "boatramp-workspace";
            version = "0.1.0";
            src = workspaceSrc;
            strictDeps = true;
            cargoExtraArgs = "--workspace";
            inherit nativeBuildInputs buildInputs;
          };
          workspaceClippy = craneLib.cargoClippy (
            clippyArgs
            // {
              cargoArtifacts = craneLib.buildDepsOnly clippyArgs;
              cargoClippyExtraArgs = "--all-targets -- -D warnings";
            }
          );

          # A pre-commit hook that mirrors CI's "Ban the anyhow crate" step (the
          # third check in the `fmt · typos · bans` job) verbatim: `anyhow` is
          # banned in favour of typed `thiserror` enums. Runs on the whole tree
          # (not just staged files) so it can't be sidestepped by a partial commit.
          banAnyhow = pkgs.writeShellScript "ban-anyhow" ''
            set -eo pipefail
            if grep -rnI --include='*.rs' -e 'anyhow' crates/; then
              echo "error: the 'anyhow' crate is banned — use typed thiserror error enums" >&2
              exit 1
            fi
            if grep -rn --include=Cargo.toml -e '\banyhow\b' crates/ Cargo.toml; then
              echo "error: a Cargo.toml reintroduced the 'anyhow' dependency" >&2
              exit 1
            fi
          '';

          # Standing rule: no AI-authorship/attribution trailers in git history.
          # `forbidAiTrailersMsg` runs at `commit-msg` and rejects a message carrying
          # `Co-Authored-By: Claude`, `Claude-Session:`, "Generated with [Claude Code]",
          # or a claude.ai/code session URL. `forbidAiTrailersPush` is the pre-push
          # belt-and-suspenders: it scans the messages of the commits actually being
          # pushed (catching anything introduced via amend/rebase/cherry-pick/import).
          aiTrailerPattern = "co-authored-by:.*(claude|anthropic\\.com)|claude-session:|generated with \\[claude code\\]|claude\\.ai/code/";
          forbidAiTrailersMsg = pkgs.writeShellScript "forbid-ai-trailers-msg" ''
            msg="$1"
            pat='${aiTrailerPattern}'
            if hits="$(grep -iEn "$pat" "$msg")"; then
              echo "error: AI-attribution trailer in commit message (banned in this repo):" >&2
              printf '%s\n' "$hits" >&2
              echo "remove the trailer line(s) and re-commit." >&2
              exit 1
            fi
          '';
          forbidAiTrailersPush = pkgs.writeShellScript "forbid-ai-trailers-push" ''
            pat='${aiTrailerPattern}'
            to="''${PRE_COMMIT_TO_REF:-}"
            from="''${PRE_COMMIT_FROM_REF:-}"
            [ -n "$to" ] || exit 0
            if [ -z "$from" ] || [ "$from" = "0000000000000000000000000000000000000000" ]; then
              commits="$(git rev-list "$to" --not --remotes 2>/dev/null)"
            else
              commits="$(git rev-list "$from..$to" 2>/dev/null)"
            fi
            rc=0
            for c in $commits; do
              if git log -1 --format='%B' "$c" | grep -iEq "$pat"; then
                echo "error: commit $c carries an AI-attribution trailer — push blocked." >&2
                rc=1
              fi
            done
            exit $rc
          '';

          # Build the single, batteries-included `boatramp` binary. The workspace
          # default is "all non-conflicting features" (see crates/boatramp/Cargo.toml),
          # so a plain `-p boatramp` build already compiles every backend — fs/S3/GCS/
          # Azure blobs, SlateDB/Cloudflare KV, TLS + ACME, HTTP/3, handlers, cluster,
          # operator, the signers, external SQL, MCP, domain-verify-dns, and the
          # console SPA. Which backend runs is a runtime choice (`--blobs`/`--kv`/
          # `--tls`), not a compile-time variant, so there is one binary for every
          # image below. The recipe lives in ./nix/package.nix (shared with
          # `overlays.default`); here we pin it to the rust-overlay toolchain so the
          # flake build matches the dev shell + CI compiler, and stage the built
          # console SPA so the `console` feature embeds the real assets (not the
          # build-script placeholder). `features` still exists for a bespoke build
          # that layers something extra, but the shipped artifacts pass none.
          mkBoatramp =
            {
              features ? [ ],
            }:
            pkgs.callPackage ./nix/package.nix {
              inherit rustPlatform features rustToolchain;
              consoleDist = consolePackage;
            };

          # One batteries-included binary backs `packages.default`, `nix run`, and
          # both OCI images; they differ only in runtime posture, not compiled code.
          # (The cluster HA / Raft image is still built from source by `boatramp
          # cloudflare`'s generated recipe — that path is separate from this flake.)
          boatrampBin = mkBoatramp { };

          # The fully-static musl + jemalloc build that backs the OCI images (see
          # ./nix/package-musl.nix). Lazily evaluated — only the Linux-only
          # `container*` packages force it, so it never builds on macOS. Built with
          # crane (dependency-split, cached in cachix) + cargo-zigbuild, so `craneLib`
          # and the cleaned `workspaceSrc` are threaded in alongside the zig toolchain.
          boatrampMuslBin = pkgs.callPackage ./nix/package-musl.nix {
            inherit craneLib rustToolchain;
            src = workspaceSrc;
            consoleDist = consolePackage;
          };

          # All-features workspace clippy for the shipped musl target (see
          # ./nix/check-musl.nix). Wired into `checks` below so `nix flake check` runs it
          # and cachix caches the compiled closure — the per-push CI can't afford this
          # (~2.5h cross-compile, GitHub-cache-evicted), but cachix amortizes it. Crane's
          # dep layer means a version bump reuses the cached third-party closure instead
          # of recompiling wasmtime/cranelift/cedar from scratch every nightly.
          boatrampMuslClippy = pkgs.callPackage ./nix/check-musl.nix {
            inherit craneLib;
            src = workspaceSrc;
          };

          # The lean `fs,slatedb` test lane on the shipped musl target, as a crane flake
          # check (PLAN-ci-nix-native Phase 1): the same `cargo-zigbuild test … --target
          # …-musl --no-default-features --features boatramp/fs,boatramp/slatedb` the hosted
          # `test` job runs, but dependency-split + pushed to the in-VM attic so the heavy
          # dep closure is substituted (not recompiled) across runs. Shares the musl/crane
          # machinery with the clippy check via the `operation` seam.
          boatrampMuslLeanTest = pkgs.callPackage ./nix/check-musl.nix {
            inherit craneLib;
            src = workspaceSrc;
            operation = "test";
            cargoFeatures = "--no-default-features --features boatramp/fs,boatramp/slatedb";
            # boatramp-docker's tests drive a real Docker daemon (bind-mode volumes,
            # cap-add, writable-root) — absent in the hermetic sandbox. Route that package
            # to the Phase-2 NixOS-VM path (which has Docker); the cert-needing aws/azure
            # client tests stay here, fixed by the SSL_CERT_FILE in check-musl.nix. This is a
            # sandbox-CAPABILITY exclusion (no Docker daemon), NOT a contention one.
            excludePackages = "--exclude boatramp-docker";
            # No per-test skips: the whole workspace lib suite runs on this shared, contended
            # crane lane, and boatramp-cluster is back IN. The convergence/delivery tests that
            # used to flake under contention — raft apply/membership polls, the scheduler &
            # messaging delivery gates, the overlay QUIC flows, the gateway-buffering throughput
            # guard — were FIXED to TOLERATE shared-resource stress (generous/event-driven
            # hang-guards; a realistic throughput floor) instead of being routed to an uncontended
            # lane. Reliability under shared load is a correctness bar: worse performance is fine,
            # failure is a bug — a timing test that only passes isolated is a bug to fix, not hide.
            skipTests = "";
            # Run workspace LIB tests only: the integration `*_live.rs` binaries are #[ignore]d LIVE
            # gates (Phase B) and one crashes on teardown in the hermetic sandbox (slatedb/libsql).
            libOnly = true;
          };

          # ---- PLAN-ci-nix-native Phase 1: scoped pure-job crane checks -------
          # Each mirrors one hosted CI job's exact `cargo-zigbuild test -p <pkg> --features
          # <X> --lib/--test …` on the shipped musl target, via the `cargoSelect`/`testFilter`
          # seam, with the test's own success marker asserted (anti-silent-skip). All run a
          # real embedded libsql engine — sandbox-safe (no daemon/network/real-DB).
          mkMuslScopedTest =
            {
              cargoSelect,
              testFilter ? "",
              assertMarker ? "",
              assertMarkers ? [ ],
              testCountFloor ? null,
              # Mutation "has-teeth" guard: env var + mutation list (each must FAIL the gate).
              mutationEnv ? "",
              mutations ? [ ],
              # General mutation form (multi-env / NAME-encoded / narrower-filter / positive).
              mutationsFull ? [ ],
              # Native glibc toolchain instead of the musl cross — for host-toolchain gates.
              # NB: NOT named `glibc` — that collides with `pkgs.glibc`, which callPackage would
              # auto-fill (a derivation) into any direct check-musl.nix call that omits it.
              useGlibc ? false,
            }:
            pkgs.callPackage ./nix/check-musl.nix {
              inherit
                craneLib
                cargoSelect
                testFilter
                assertMarker
                assertMarkers
                testCountFloor
                mutationEnv
                mutations
                mutationsFull
                useGlibc
                ;
              src = workspaceSrc;
              operation = "test";
            };
          # The admin + session capability live gates (in-process, no external service) as merge
          # gates — previously only in the manually-disabled capability workflow.
          boatrampMuslAdminLiveGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features admin";
            testFilter = "--test admin_live -- --ignored --nocapture";
            assertMarker = "ADMIN CAPABILITY GATE OK";
          };
          boatrampMuslSessionLiveGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features session";
            # The raw ABI guest and its Rust-SDK twin; the JS twin needs the JS components built and
            # runs in ci.yml's `live gate (js-sdk-data-plane)`.
            testFilter = "--test session_live -- --ignored --nocapture --skip js_sdk";
            assertMarkers = [
              "SESSION CAPABILITY GATE OK [raw]"
              "SESSION CAPABILITY GATE OK [rust-sdk]"
            ];
          };
          # test-gdc-target: GDC @tenant(scope: target) read confines to B's public subset.
          boatrampMuslGdcTest = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,oidc";
            testFilter = "--lib gdc_target_read_isolates_to_b_public_subset_on_a_real_engine -- --ignored --nocapture";
            assertMarker = "GDC TARGET-TENANT ISOLATION OK";
          };
          # test-target-plain-wasm: the non-federated Tenancy::Target orm+raw-sql read/write
          # isolation battery (6 tests) on a real libsql engine.
          boatrampMuslPlainWasmTest = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,oidc";
            testFilter = "--lib plain_wasm_target -- --ignored --nocapture";
            assertMarker = "PLAIN-WASM TARGET ISOLATION OK";
          };
          # test-rawsql-own-confinement: raw-SQL own/session AST confinement on real libsql.
          boatrampMuslRawsqlTest = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features sql";
            testFilter = "--test rawsql_own_confinement -- --ignored --nocapture";
            assertMarker = "RAWSQL OWN-CONFINEMENT AST OK [libsql]";
            # has-teeth: reverting the confinement to the OLD escapable string marker, and to
            # no-confinement, each MUST turn the AST own-confinement gate RED.
            mutationEnv = "RAWSQL_CONFINE_MUTATION";
            mutations = [
              "string-marker"
              "no-confinement"
            ];
          };
          # test-server-features: the server feature-union merge-gate lane (the BULK of the
          # hosted gate's time) — the whole boatramp-server suite under the shipped feature
          # union, with the anti-silent-drop floor (SERVER_FEATURES_MIN=344 in
          # .github/test-count-baseline). No testFilter ⇒ run everything in scope; the floor
          # catches a `#[cfg]`/feature-gate mistake that silently drops a module. Heavy → cpu4.
          # (The ~50 named sub-gates in the hosted job — admission/secret-floor/blob/egress/
          # compute-shim — run WITHIN this suite; grouped per-feature sub-checks that assert
          # their individual markers are the remaining Phase-A tranche, see CUTOVER-ci-pool.md.)
          boatrampMuslServerFeaturesTest = mkMuslScopedTest {
            # `--lib` scopes to the feature-union UNIT suite. The whole-suite run also executes the
            # `*_live.rs` integration binaries (dns_publish/email/kv-stratum/session/tcp-listener/…),
            # which are #[ignore]d LIVE gates (0 tests run) that belong in Phase B — and one of them
            # crashes on teardown in the hermetic sandbox (the slatedb/libsql class). `--lib` excludes
            # them (zero coverage lost) and makes the floor's `-- --list` enumerate only lib tests
            # (so listing never executes the crashy integration binaries either).
            cargoSelect = "-p boatramp-server --features handlers,oidc,mcp,compression,domain-verify-dns --lib";
            # Skip 4 gateway-BUFFERING tests (proxy.rs) that are wall-clock/resource/tempfile
            # sensitive — they pass on the hosted runner (v0.77.0 shipped green) but flake in the
            # CPU-constrained hermetic sandbox (same class as the drain-backstop lean skips). They
            # are NOT dropped: they run faithfully in the hosted gate / a Phase-B VM lane. --skip
            # still LISTS them, so the floor count is unaffected.
            testFilter = "-- --skip buffer_body_to_length_in_is_bounded_and_leaves_no_tempfile --skip gateway_buffering_cap_503_when_saturated_then_reusable --skip buffer_body_to_length_in_completes_slow_but_steady_upload --skip native_client_buffers_length_unknown_body_to_fixed_length --nocapture";
            # Lib-only `-- --list` count observed at 755 (731 passed + 4 skipped + 20 ignored);
            # floor 745 keeps a ~10-test anti-silent-drop margin.
            testCountFloor = 745;
          };
          # test-handlers: the whole boatramp-handlers suite (all features) on musl. Floor
          # tightened to the observed pool `--list` count (361) minus a ~6-test drift margin;
          # the loose historical baseline was HANDLERS_MIN=225. Raise it when adding tests.
          boatrampMuslHandlersTest = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --all-features";
            testCountFloor = 355;
          };
          # test-orm-tenancy: ORM in-site tenant isolation on a real libsql engine (scoped,
          # `#[ignore]`d live battery, marker-asserted).
          boatrampMuslOrmTenancyTest = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features sql";
            testFilter = "--test orm_tenant_isolation -- --ignored --nocapture";
            assertMarker = "ORM IN-SITE TENANT ISOLATION OK";
          };
          # test-handlers-sql: the scoped/unscoped write cross-surface gate — one of the ~50
          # server-features sub-gates, run under the `sql` feature the union doesn't carry.
          boatrampMuslHandlersSqlGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features sql";
            testFilter = "scoped_unscoped_write_cross_surface_gate -- --nocapture";
            assertMarker = "SCOPED UNSCOPED-WRITE CROSS-SURFACE OK";
            # #503 has-teeth: each mutation widens/arms one way and MUST turn the gate RED.
            mutationEnv = "BOATRAMP_503_MUTATION";
            mutations = [
              "m1_widen_allowlist"
              "m2_arm_before_resolve"
              "m3_widen_read"
              "m6_target_allow"
              "m7_raw_exemption_reintroduced"
            ];
          };
          # test-ondemand-tls group (server-features sub-gates under acme-dns,cluster — a
          # feature set the union doesn't carry): the on-demand abuse gate + the listener
          # composite, one invocation, BOTH markers asserted (grouped multi-marker check).
          boatrampMuslOnDemandTlsGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp --features acme-dns,cluster";
            # Two distinct test paths in one invocation: both filters go AFTER `--` (libtest ORs
            # multiple filter args). `cargo test name1 name2` before `--` is rejected — cargo takes
            # only one TESTNAME positional.
            testFilter = "-- on_demand_tls::tests::on_demand_abuse_gate acme_dns::tests::listener_composite --nocapture";
            assertMarkers = [
              "ON-DEMAND ABUSE GATE OK"
              "LISTENER ON-DEMAND TLS COMPOSITE OK"
            ];
            # has-teeth: neutering the #02 verified-domain allowlist MUST turn the abuse gate RED
            # (listener_composite re-runs too and still passes — the abuse-gate failure fails the run).
            mutationEnv = "BOATRAMP_ONDEMAND_MUTATION";
            mutations = [ "skip_allowlist" ];
          };
          # test-tcp-listener gate (server-features sub-gate under the tcp-listener feature).
          boatrampMuslTcpListenerGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features tcp-listener";
            testFilter = "tcp_listener_dispatch_gate -- --nocapture";
            assertMarker = "TCP-LISTENER DISPATCH OK";
            # has-teeth: each mutation drops one inbound-TCP dispatch/no-raw-sockets property → RED.
            mutationEnv = "BOATRAMP_TCPLISTENER_MUTATION";
            mutations = [
              "drop_posture"
              "admit_undeclared"
              "add_socket_authority"
            ];
          };
          # test-engine-gates group (server-features sub-gates under the engine feature): blob
          # tenant-confinement + tcp-egress allowlist + dynamic connect-decision. (The union's
          # blob_dimension0_gate marker is covered by test-server-features, not here.)
          boatrampMuslEngineGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features engine";
            testFilter = "-- blob_tenant_confinement_gate tcp_egress_allowlist_gate dynamic_connect_decision_gates_posture_ssrf_and_name --nocapture";
            assertMarkers = [
              "BLOB TENANT-CONFINEMENT OK"
              "TCP-EGRESS ALLOWLIST OK"
              "DYNAMIC EGRESS GATE OK"
            ];
            # has-teeth: the three engine sub-gates each read a DIFFERENT mutation env; every
            # mutation re-runs the whole 3-test filter and MUST turn it RED (the targeted test fails).
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_BLOBCONFINE_MUTATION";
                  val = v;
                })
                [
                  "cross_tenant_open"
                  "no_tenant_expands"
                  "multitenant_open"
                  "disabled_denied"
                  "shared_denied"
                  "traversal_allowed"
                ]
              )
              ++ (map
                (v: {
                  env = "BOATRAMP_TCPEGRESS_MUTATION";
                  val = v;
                })
                [
                  "admit_unallowlisted"
                  "admit_bind_listen"
                  "drop_posture"
                  "drop_dynamic_posture"
                  "admit_unallowlisted_dynamic"
                ]
              );
          };
          # test-session-egress gate (sub-gate under handlers,tcp-egress,session).
          boatrampMuslSessionEgressGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,tcp-egress,session";
            testFilter = "session_egress_parity_gate -- --nocapture";
            assertMarker = "SESSION EGRESS PARITY OK";
            # has-teeth: reverting the synthesis to deny-all MUST turn the parity gate RED.
            mutationEnv = "BOATRAMP_TCPEGRESS_MUTATION";
            mutations = [ "drop_session_egress" ];
          };
          # test-tcp-egress group (sub-gates under the tcp-egress feature): the dynamic HTTP-egress
          # gate, the egress-register scope gate, and the whole `tcp_egress::` TLS-wrap/gate-reuse/
          # STARTTLS module (8 markers). The hosted job's extra `tcpegress_tls_wrap_gate` /
          # `starttls_round_trip` / `connect_tls_opportunistic` invocations are BOATRAMP_*_MUTATION
          # anti-regression sub-loops of module tests already covered here (noted in CUTOVER).
          boatrampMuslTcpEgressGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features tcp-egress";
            # http_egress_dynamic_gate + the whole tcp_egress:: TLS/gate-reuse/STARTTLS module (7
            # markers, all proven green). `runtime_egress_overlay` writes a different marker and
            # `EGRESS-REGISTER SCOPE GATE OK` is a separate boatramp-server/egress-register test —
            # split out below (test-egress-register), not conflated here.
            testFilter = "-- http_egress_dynamic_gate tcp_egress:: --nocapture";
            assertMarkers = [
              "HTTP-EGRESS DYNAMIC GATE OK"
              "TCP-EGRESS TLS WRAP OK"
              "TCP-EGRESS GATE REUSE OK"
              "TCP-EGRESS PROMOTE DIALER GATE REUSE OK"
              "TCP-EGRESS GATE REUSE PLAINTEXT OK"
              "TCP-EGRESS STARTTLS OK"
              "TCP-EGRESS STARTTLS OPPORTUNISTIC OK"
            ];
            # has-teeth: the http-egress gate (shared BR-REQ-2 env + http-specific seam) and the
            # TLS-wrap module gate (Build A/B), each re-run NARROWED to the affected test. The
            # opportunistic-on-pull case is a POSITIVE mutation — it must still PASS but flip
            # connect-tls to ADMIT (printing `MUTATION ADMITTED`), proving the refusal is load-bearing.
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_TCPEGRESS_MUTATION";
                  val = v;
                  filter = "http_egress_dynamic_gate -- --nocapture";
                })
                [
                  "admit_unallowlisted_dynamic"
                  "drop_dynamic_posture"
                ]
              )
              ++ (map
                (v: {
                  env = "BOATRAMP_HTTPEGRESS_MUTATION";
                  val = v;
                  filter = "http_egress_dynamic_gate -- --nocapture";
                })
                [
                  "skip_tls_wrap"
                  "skip_response_cap"
                  "skip_head_bound"
                ]
              )
              ++ [
                {
                  env = "BOATRAMP_TCPEGRESS_TLS_MUTATION";
                  val = "skip_tls_wrap";
                  filter = "tcpegress_tls_wrap_gate -- --nocapture";
                }
                {
                  env = "BOATRAMP_TCPEGRESS_TLS_MUTATION";
                  val = "skip_start_tls_wrap";
                  filter = "starttls_round_trip_upgrades_to_real_tls -- --nocapture";
                }
                {
                  env = "BOATRAMP_TCPEGRESS_TLS_MUTATION";
                  val = "admit_opportunistic_on_pull";
                  filter = "connect_tls_opportunistic_mutation_seam -- --nocapture";
                  expect = "pass";
                  marker = "MUTATION ADMITTED";
                }
              ];
          };
          # test-egress-register gate (sub-gate under the egress-register feature, boatramp-server):
          # the per-workload scope-write gate.
          boatrampMuslEgressRegisterGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features egress-register";
            testFilter = "per_workload_scope_write_targets_only_the_baked_key -- --nocapture";
            assertMarker = "EGRESS-REGISTER SCOPE GATE OK";
            # has-teeth: neutering the baked key (a guest writes ANOTHER workload's egress) → RED.
            mutationEnv = "BOATRAMP_EGRESSREG_MUTATION";
            mutations = [ "cross_workload" ];
          };
          # test-wildcard-consumer: the fan-in queue-consumer gate — TWO package scopes (server
          # + core), exit-code gated (no OK marker in the hosted job; the exact test filters
          # passing IS the gate). Mirrored 1:1 as two scoped checks.
          boatrampMuslWildcardServer = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers --lib";
            testFilter = "-- tests::tenant_template_fans_in_over_concrete_topics_each_own_dlq tests::non_template_consumer_still_exact_matches tests::bind_verify_quarantines_a_tenant_seal_mismatch tests::orphaned_signal_fires_only_for_an_uncovered_topic --nocapture";
          };
          boatrampMuslWildcardCore = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core --lib";
            testFilter = "-- messaging::tests::tenant_tmpl_matches_exact_is_literal_and_binds_no_tenant messaging::tests::tenant_tmpl_matches_template_captures_the_tenant_segment messaging::tests::tenant_tmpl_matches_is_single_segment_never_crosses_slash messaging::tests::tenant_tmpl_matches_repeated_slots_must_agree messaging::tests::dead_letter_quarantines_a_claimed_message_terminally messaging::tests::indexed_topics_enumerates_concrete_topics --nocapture";
          };
          # test-slatedb-wal-recovery: the empty-tail WAL incident test. GLIBC (native toolchain) —
          # the on-disk close→reopen SIGSEGVs on process exit under the static-musl harness, so the
          # hosted job runs it on the host on purpose; the glibc=true path mirrors that faithfully.
          # `#[ignore]`d (heavy on-disk battery), run unignored here + marker-asserted.
          boatrampGlibcSlatedbWal = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-storage --features slatedb --lib";
            testFilter = "empty_tail_wal_object_is_tolerated_and_data_survives -- --ignored --nocapture";
            assertMarker = "EMPTY WAL TAIL RECOVERED OK";
          };
          # test-name-allowlist (resource-name allowlist gate) — a multi-package glibc job in ci.yml;
          # run here on musl (these are toolchain-independent pure-logic gates, so musl reuses the
          # cached dep closure). Small-crate slices (core/container) that build even while the big
          # boatramp-server slices are infra-blocked; exit-code gated like the hosted job.
          # The boatramp-server (name_allowlist_gate) + boatramp-default (token::offline_mint) slices
          # and the sql-postgres (G6) step are tracked separately (server-build infra + Phase B).
          boatrampMuslNameAllowlistCore = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core";
            testFilter = "--lib -- project::tests::resource_name_rejects_unicode_homoglyphs project::tests::validator_matches_the_slug_oracle --nocapture";
          };
          boatrampMuslNameAllowlistCoreAuthz = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core --features authz";
            testFilter = "--lib cedar::tests::cedar_matches_oracle_default_policy -- --nocapture";
          };
          boatrampMuslNameAllowlistContainer = mkMuslScopedTest {
            cargoSelect = "-p boatramp-container";
            testFilter = "--lib resolvconf::tests::newline_in_project_cannot_inject_a_second_nameserver_line -- --nocapture";
          };
          # The server-side name-allowlist gate binary (G1–G7 + the OIDC feeder G2c). Pure-logic /
          # local-mock, so run on musl (reuses the musl machinery); exit-code gated like the hosted job.
          boatrampMuslNameAllowlistServer = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features oidc";
            testFilter = "--test name_allowlist_gate";
          };
          # G6 escape-hatch containment. CORRECTION (was tracked as needing a real Postgres / routed
          # to Phase B — WRONG): `derived_managed_db_workload` is a pure (project,name)->workload
          # string function with zero DB I/O; `--features sql-postgres` only compiles the module in
          # (it lives behind that feature gate), it is NOT a live-Postgres dependency. Read the test
          # body (crates/boatramp-storage/src/tenant_provision.rs) before routing a gate to the VM
          # tranche on a stale assumption. Pure-logic, so musl like its siblings above.
          boatrampMuslNameAllowlistG6 = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features sql-postgres";
            testFilter = "--lib tenant_provision::tests::escape_hatch_workload_differs_by_project -- --nocapture";
          };
          # kv-sql-backend's no-DB battery (ci.yml ~3615-3653, "kv-sql no-DB gates (MemoryKv /
          # SQLite / types)") — needs zero live service (MemoryKv/embedded-SQLite/deterministic),
          # so it's crane, not the VM tranche (test-kv-sql-backend covers the real-PG/MySQL half).
          # Split into 4 checks, one per ci.yml sub-command's exact (pkg, features) scope — same
          # convention as the name-allowlist core/core-authz/container split above. Each asserts
          # the SAME literal "test result: ok. N passed" ci.yml greps (anti-silent-drop by exact
          # count, not just a marker).
          boatrampMuslKvSqlNoDbCore = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core";
            testFilter = "--lib -- crownjewel_concurrent_secret_rotation_no_lost_update crownjewel_rotate_vs_delete_no_resurrection crownjewel_tenant_name_cap_holds_under_concurrency crownjewel_concurrent_policy_edit_no_lost_write shared_election_single_leader_under_concurrency shared_control_plane_identity_detects_commingle_and_split_brain kv_dump_roundtrip_preserves_all_keys kv_export_contains_no_plaintext_secret_or_kek kv_import_refuses_nonempty_destination_without_force kv_import_dryrun_mutates_nothing --test-threads=1";
            assertMarker = "test result: ok. 10 passed";
          };
          boatrampMuslKvSqlNoDbSqlite = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features sql";
            testFilter = "--lib -- sqlkv_ --test-threads=1";
            assertMarker = "test result: ok. 11 passed";
          };
          boatrampMuslKvSqlNoDbServer = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers";
            testFilter = "--lib -- shared_stale_authz_fence_denies_on_missed_invalidation shared_revoked_token_denied_across_nodes_without_notify shared_fail_closed_on_db_unreachable local_mode_authz_read_error_does_not_shed shared_stale_graphql_registry_hidden_field_not_served_without_notify shared_graphql_registry_fails_closed_on_db_unreachable --test-threads=1";
            assertMarker = "test result: ok. 6 passed";
          };
          boatrampMuslKvSqlNoDbTypes = mkMuslScopedTest {
            cargoSelect = "-p boatramp-types";
            testFilter = "--lib -- kv_export_import_require_system_admin --test-threads=1";
            assertMarker = "test result: ok. 1 passed";
          };
          # The CLI offline-mint feeder refusal (end-to-end, in the batteries-included `boatramp` bin).
          boatrampMuslTokenOfflineMint = mkMuslScopedTest {
            cargoSelect = "-p boatramp";
            testFilter = "--lib token::tests::offline_mint_refuses_nonconforming_role_target -- --nocapture";
          };
          # MUTATION "has-teeth" gate PATTERN (the #503 convention) — first of the ~20. The
          # record-verify DNS-match gate (boatramp-types, small crate → provable even while the
          # big-build infra issue persists): base run passes + marker, then each mutation
          # (missing_is_ok / mismatch_is_ok / accept_illegal_mode) MUST fail the gate. Validates
          # the inverted mutation seam that the remaining mutation gates reuse.
          boatrampMuslRecordVerifyGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-types --features record-verify-gate-mutation";
            testFilter = "record_verify_match_gate -- --nocapture";
            assertMarker = "RECORD-VERIFY MATCH OK";
            mutationEnv = "BOATRAMP_RECORDVERIFY_MUTATION";
            mutations = [
              "missing_is_ok"
              "mismatch_is_ok"
              "accept_illegal_mode"
            ];
          };

          # ---- Remaining *-gate-mutation has-teeth gates (the long tail) -----
          # Each mirrors one of the mutation-verified sub-gates embedded in the hosted
          # `test-server-features` job (ci.yml ~442-1783), migrated as its own scoped crane check
          # reusing the mutationEnv / mutationsFull seam. Grouped by `cargoSelect` so each distinct
          # feature set is ONE dep layer. Markers + mutation-RED proofs are faithful to the hosted job.

          # types gates (LIGHT, no wasmtime): the two-tier gateway gate + the ext-method routing gate
          # in one boatramp-types check. gateway needs its `-gate-mutation` feature compiled in (env
          # inert until armed); ext-method is feature-independent and rides along.
          boatrampMuslGatewayExtMethodGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-types --features gateway-gate-mutation";
            testFilter = "-- gateway::tests::gateway_mutation_gate ext_method_routing_gate --nocapture";
            assertMarkers = [
              "GATEWAY MUTATION GATE OK"
              "EXT-METHOD ROUTING OK"
            ];
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_GATEWAY_MUTATION";
                  val = v;
                  filter = "gateway::tests::gateway_mutation_gate -- --nocapture";
                })
                [
                  "skip_reserved"
                  "skip_egress"
                ]
              )
              ++ (map
                (v: {
                  env = "BOATRAMP_EXTMETHOD_MUTATION";
                  val = v;
                  filter = "ext_method_routing_gate -- --nocapture";
                })
                [
                  "drop_ext_match"
                  "drop_wildcard"
                  "admit_nontoken"
                ]
              );
          };

          # compute blob-shim (scoped + LIST) + kv-shim, one boatramp-server `handlers` check. Each
          # mutation re-runs the affected test(s) and MUST go RED (env-armed, no extra feature).
          boatrampMuslComputeShimGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers";
            testFilter = "-- compute_blob_shim_scoped_gate compute_blob_shim_list_scoped_gate compute_kv_shim_scoped_gate --nocapture";
            assertMarkers = [
              "COMPUTE BLOB-SHIM SCOPED OK"
              "COMPUTE BLOB-SHIM LIST SCOPED OK"
              "COMPUTE KV-SHIM SCOPED OK"
            ];
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_COMPUTEBLOB_MUTATION";
                  val = v;
                  filter = "-- compute_blob_shim_scoped_gate compute_blob_shim_list_scoped_gate --nocapture";
                })
                [
                  "allow_cross_container"
                  "allow_traversal"
                  "admit_unmatched"
                  "skip_marker"
                  "list_no_strip"
                  "escape_prefix"
                  "show_marker"
                ]
              )
              ++ (map
                (v: {
                  env = "BOATRAMP_COMPUTEKV_MUTATION";
                  val = v;
                  filter = "compute_kv_shim_scoped_gate -- --nocapture";
                })
                [
                  "allow_cross_bucket"
                  "admit_unmatched"
                ]
              );
          };
          # compute messaging-shim — the hosted job runs it under BARE boatramp-server (no handlers
          # feature), so keep it faithful as its own check rather than folding into the handlers group.
          boatrampMuslComputeMessagingGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server";
            testFilter = "compute_messaging_shim_scoped_gate -- --nocapture";
            assertMarker = "COMPUTE MESSAGING-SHIM SCOPED OK";
            mutationEnv = "BOATRAMP_COMPUTEMESSAGING_MUTATION";
            mutations = [
              "allow_cross_topic"
              "allow_traversal"
              "admit_unmatched"
            ];
          };

          # multi-issuer trust + system-principal P1/deploy-class, one boatramp-server handlers,oidc
          # check carrying BOTH `-gate-mutation` features (independent test-only seams, additive).
          boatrampMuslIssuerSyspServerGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,oidc,issuer-trust-gate-mutation,system-principal-gate-mutation";
            testFilter = "--lib -- issuer_trust_policy_discovery_and_ssrf_gates p1_system_when_with_a_non_exact_issuer_fails_closed deploy_class_is_system_only_for_a_global_system_admin --nocapture";
            assertMarkers = [
              "MULTI-ISSUER TRUST OK"
              "SYSTEM PRINCIPAL EXACT-ISSUER OK"
              "SYSTEM PRINCIPAL DEPLOY-CLASS OK"
            ];
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_ISSUERTRUST_MUTATION";
                  val = v;
                  filter = "--lib issuer_trust_policy_discovery_and_ssrf_gates";
                })
                [
                  "skip_iss_policy"
                  "loosen_suffix_anchor"
                  "skip_jwks_host_pin"
                  "skip_ssrf_guard"
                ]
              )
              ++ [
                {
                  env = "BOATRAMP_SYSPRINCIPAL_MUTATION";
                  val = "skip_exact_issuer";
                  filter = "--lib p1_system_when_with_a_non_exact_issuer_fails_closed";
                }
                {
                  env = "BOATRAMP_SYSPRINCIPAL_MUTATION";
                  val = "deploy_class_any_is_system";
                  filter = "--lib deploy_class_is_system_only_for_a_global_system_admin";
                }
              ];
          };

          # system-principal activation + seal, one boatramp-core check (authz carries the COSE signer
          # the seal test needs; the activation test is unaffected by authz being on).
          boatrampMuslSyspCoreGates = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core --features authz,system-principal-gate-mutation";
            testFilter = "--lib -- activation_principal_is_per_site_and_fail_closed system_signed_context_is_positive_marker_only_and_tenant_free --nocapture";
            assertMarkers = [
              "SYSTEM PRINCIPAL ACTIVATION OK"
              "SYSTEM PRINCIPAL SEAL OK"
            ];
            mutationsFull =
              (map
                (v: {
                  env = "BOATRAMP_SYSPRINCIPAL_MUTATION";
                  val = v;
                  filter = "--lib activation_principal_is_per_site_and_fail_closed";
                })
                [
                  "content_keyed"
                  "skip_clear"
                ]
              )
              ++ [
                {
                  env = "BOATRAMP_SYSPRINCIPAL_MUTATION";
                  val = "infer_system_from_missing_tenant";
                  filter = "--lib system_signed_context_is_positive_marker_only_and_tenant_free";
                }
              ];
          };

          # consumer/cron blob-scope gate (boatramp-server handlers + its mutation feature).
          boatrampMuslConsumerScopeGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,consumer-scope-gate-mutation";
            testFilter = "--lib consumer_scope_is_project_qualified_and_isolated -- --nocapture";
            assertMarker = "CONSUMER BLOB SCOPE OK";
            mutationEnv = "BOATRAMP_CONSUMERSCOPE_MUTATION";
            mutations = [ "bare_scope" ];
          };

          # default-scope Finding-8 gates — NAME-encoded `BOATRAMP_DEFAULTSCOPE_MUTATE_<x>=1` seams,
          # one check per crate (core disjointness / server reservation / storage blob fallback+retire).
          boatrampMuslDefaultScopeCore = mkMuslScopedTest {
            cargoSelect = "-p boatramp-core --features default-scope-gate-mutation";
            testFilter = "default_scope_disjoint_gate -- --nocapture";
            assertMarker = "DEFAULT-SCOPE DISJOINT OK";
            mutationsFull = [
              {
                env = "BOATRAMP_DEFAULTSCOPE_MUTATE_BARE_QUALIFIED";
                val = "1";
              }
            ];
          };
          boatrampMuslDefaultScopeServer = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features default-scope-gate-mutation";
            testFilter = "create_project_reserves_default -- --nocapture";
            assertMarker = "DEFAULT-SCOPE RESERVE OK";
            mutationsFull = [
              {
                env = "BOATRAMP_DEFAULTSCOPE_MUTATE_ACCEPT_DEFAULT";
                val = "1";
              }
            ];
          };
          boatrampMuslDefaultScopeStorage = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features default-scope-gate-mutation";
            testFilter = "default_scope_fallback_gate -- --nocapture";
            assertMarker = "DEFAULT-SCOPE FALLBACK OK";
            mutationsFull = [
              {
                env = "BOATRAMP_DEFAULTSCOPE_MUTATE_DISABLE_FALLBACK";
                val = "1";
              }
              {
                env = "BOATRAMP_DEFAULTSCOPE_MUTATE_RETIRE_BEFORE_VERIFY";
                val = "1";
              }
            ];
          };

          # blob-read fault-class gate (boatramp-storage s3). The mutation feature is compiled in for
          # both runs; the base (env unset) prints the marker, flatten_403 re-runs the classifier → RED.
          boatrampMuslBlobFaultGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-storage --features s3,blob-fault-gate-mutation";
            testFilter = "blob_fault -- --nocapture";
            assertMarker = "BLOB READ FAULT CLASS OK";
            mutationsFull = [
              {
                env = "BOATRAMP_BLOBFAULT_MUTATION";
                val = "flatten_403";
                filter = "blob_fault::tests::classifier_distinguishes_every_read_outcome";
              }
            ];
          };

          # blob-list prefix-confinement gate (boatramp-handlers engine + its mutation feature).
          boatrampMuslBlobListGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features engine,blob-list-gate-mutation";
            testFilter = "blob_list_prefix_confinement_gate -- --nocapture";
            assertMarker = "BLOB LIST PREFIX-CONFINEMENT OK";
            mutationEnv = "BOATRAMP_BLOBLIST_MUTATION";
            mutations = [
              "escape_prefix"
              "no_strip"
              "show_marker"
            ];
          };

          # on_unresolved:pass confinement gate (boatramp-handlers engine,sql + its mutation feature);
          # deny_pass must turn BOTH surfaces (blob + sql_marker) RED (the run fails ⇒ verified).
          boatrampMuslPassGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-handlers --features engine,sql,pass-gate-mutation";
            testFilter = "on_unresolved_pass_confinement_gate -- --nocapture";
            assertMarkers = [
              "ON-UNRESOLVED PASS OK (blob)"
              "ON-UNRESOLVED PASS OK (sql_marker)"
            ];
            mutationEnv = "BOATRAMP_PASS_MUTATION";
            mutations = [ "deny_pass" ];
          };

          # blob per-project isolation gate (boatramp-node handlers + its mutation feature).
          boatrampMuslBlobPerProjectGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-node --features handlers,blob-perproject-gate-mutation";
            testFilter = "--lib blob_per_project_isolation_gate -- --nocapture";
            assertMarker = "BLOB PER-PROJECT ISOLATION OK";
            mutationsFull = [
              {
                env = "BOATRAMP_BLOB_PERPROJECT_MUTATION";
                val = "1";
                filter = "--lib blob_per_project_isolation_gate";
              }
            ];
          };

          # test-cluster grab-bag → the 5 sandbox-safe boatramp-server `conformance` marker gates in ONE
          # grouped check (shared `-p boatramp-server --features handlers` dep layer, attic-cached from
          # the compute-shim check). Each is marker-asserted; `--test conformance` + the 5 filters run
          # them in one invocation. (messaging-stats / tenant-secrets / secret-allowlist / edge-visibility
          # / graphql-edge-scope — ci.yml 3921-3975.)
          boatrampMuslConformanceMarkers = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers";
            testFilter = "--test conformance -- messaging_stats_reads_own_tenant tenant_secrets_scoped_end_to_end handler_secret_allowlist_scopes_the_site_pool_end_to_end edge_visibility_hides_an_internal_op_from_the_external_edge graphql_edge_is_scoped_to_the_endpoint_route_not_the_whole_site handler_routes_refuse_non_canonical_paths_before_the_guest split_control_invoke_still_seals_host_authority_headers --nocapture";
            assertMarkers = [
              "MESSAGING-STATS TENANT-SCOPED OK"
              "TENANT SECRETS SCOPED OK"
              "SECRET ALLOWLIST SCOPED OK"
              "EDGE VISIBILITY INTERNAL OK"
              "GRAPHQL EDGE ROUTE-SCOPED OK"
              "HANDLER CANONICAL-PATH GUARD OK"
              "SPLIT-CONTROL HOST-AUTHORITY SEAL OK"
            ];
          };

          # test-requires-admission: the deploy-time `requires` admission on every path that makes a
          # component reachable (function deploy / rollback / alias, site route activation, site
          # alias) + the bounded manifest read — `tests/requires_admission.rs`, on a host built WITHOUT
          # `orm-subquery` (so the cfg-sensitive cases exercise the refusal).
          boatrampMuslRequiresAdmission = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers";
            testFilter = "--test requires_admission -- --nocapture";
            assertMarkers = [
              "REQUIRES ADMISSION (function lane, orm-subquery=false) OK"
              "REQUIRES ADMISSION (route lane, orm-subquery=false) OK"
              "REQUIRES ADMISSION (rollback + alias) OK"
              "REQUIRES ADMISSION (site alias) OK"
              "REQUIRES ADMISSION (bounded manifest read) OK"
            ];
          };

          # test-tenancy-strict: tenancy config refuses unknown keys end to end — a deployment / site
          # config / schema upload with an unknown tenancy key is a 422 that stores nothing, and an
          # undecodable STORED value fails closed (`tests/tenancy_strict.rs`).
          boatrampMuslTenancyStrict = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers";
            testFilter = "--test tenancy_strict -- --nocapture";
            assertMarkers = [
              "TENANCY STRICT (deployment upload) OK"
              "TENANCY STRICT (site config + schema upload) OK"
              "TENANCY STRICT (stored state fails closed) OK"
            ];
          };

          # test-cluster grab-bag → the s3/blob NAME-encoded `BOATRAMP_*_MUTATE_<x>=1` has-teeth gates
          # (ci.yml 4068-4316). All `--lib`, sandbox-safe; each marker-asserted + every mutation must go
          # RED (via the mutationsFull NAME-encoded form). Toolchain matches ci.yml: s3-ingress + blob-upload
          # on musl; the s3/fs cloud-adjacent ones on glibc (the host-toolchain precedent — s3-sealed-cred's
          # `s3` feature drags the cloud-SDK musl-crypto clash; the fs-only ones are colocated there).
          boatrampMuslS3IngressGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features s3-ingress-gate-mutation --lib";
            testFilter = "s3_ingress::gate::battery::s3_ingress_scoped_and_sigv4_gate -- --nocapture";
            assertMarker = "S3 INGRESS SCOPED+SIGV4 OK";
            mutationsFull =
              map
                (m: {
                  env = "BOATRAMP_S3INGRESS_MUTATE_${m}";
                  val = "1";
                })
                [
                  "SKIP_SCOPE"
                  "SKIP_SIGV4"
                  "SKIP_SHA256"
                  "SKIP_CREATE_ONLY"
                  "SKIP_STANDALONE_SITE"
                ];
          };
          boatrampMuslBlobUploadGate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features blob-upload";
            testFilter = "--test conformance blob_upload_tenant_template_scoped -- --nocapture";
            assertMarker = "BLOB-UPLOAD TENANT-TEMPLATE SCOPED OK";
            mutationsFull = [
              {
                env = "BOATRAMP_BLOB_TENANT_TEMPLATE_MUTATE_SKIP_HOST_FORCE";
                val = "1";
              }
            ];
          };
          boatrampGlibcS3SealedCredGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-node --features s3-sealed-cred-gate-mutation --lib";
            testFilter = "s3_credential::gate::s3_sealed_cred_sourcing_gate -- --nocapture";
            assertMarker = "S3 SEALED-CRED SOURCING OK";
            mutationsFull =
              map
                (m: {
                  env = "BOATRAMP_S3SEALED_MUTATE_${m}";
                  val = "1";
                })
                [
                  "READ_ENV"
                  "ENV_FALLBACK"
                  "PLAIN_DEBUG"
                ];
          };
          boatrampGlibcBlobMigrateGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-storage --features blob-migrate-gate-mutation --lib";
            testFilter = "blob_migrate::gate::blob_migrate_complete_gate -- --nocapture";
            assertMarker = "BLOB MIGRATE COMPLETE OK";
            mutationsFull =
              map
                (m: {
                  env = "BOATRAMP_BLOBMIG_MUTATE_${m}";
                  val = "1";
                })
                [
                  "DROP_LAST"
                  "SKIP_ALWAYS"
                  "REWRITE_KEY"
                  "DELETE_SOURCE"
                ];
          };
          boatrampGlibcBlobDrainGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-server --features blob-drain-gate-mutation --lib";
            testFilter = "blob_drain::gate::blob_drain_daemon_mediated_gate -- --nocapture";
            assertMarker = "BLOB DRAIN DAEMON-MEDIATED OK";
            mutationsFull =
              map
                (m: {
                  env = "BOATRAMP_BLOBDRAIN_MUTATE_${m}";
                  val = "1";
                })
                [
                  "REVERSE_DIRECTION"
                  "DELETE_SOURCE"
                  "IGNORE_NO_FALLBACK"
                  "LOWER_AUTHZ"
                ];
          };
          boatrampGlibcBlobFallbackGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-node --features blob-fallback-gate-mutation --lib";
            testFilter = "blob_fallback::gate::blob_fallback_zero_gap_gate -- --nocapture";
            assertMarker = "BLOB FALLBACK ZERO-GAP OK";
            mutationsFull =
              map
                (m: {
                  env = "BOATRAMP_BLOBFB_MUTATE_${m}";
                  val = "1";
                })
                [
                  "NO_FALLBACK"
                  "REVERSE_PRECEDENCE"
                  "WRITE_SECONDARY"
                  "FALLBACK_ON_ERROR"
                  "ALLOW_CP_FALLBACK"
                  "PRUNE_ANYWAY"
                  "REWRITE_KEY"
                  "MAPPED_FALLBACK"
                ];
          };

          # test-cluster grab-bag → the remaining sandbox-safe crane gates (Batch 3c, non-timing).
          # managed-db declaration (#501): node, sql-postgres is compile-only (no real PG). + its authz
          # axis (#501 Stage B): a boatramp-types pure gate (publisher refused / admin allowed).
          boatrampMuslManagedDbDeclare = mkMuslScopedTest {
            cargoSelect = "-p boatramp-node --features sql-postgres,handlers --lib";
            testFilter = "managed_db_declaration_scoped_gate -- --nocapture";
            assertMarker = "MANAGED-DB DECLARATION SCOPED OK";
          };
          boatrampMuslManagedDbAuthz = mkMuslScopedTest {
            cargoSelect = "-p boatramp-types --lib";
            testFilter = "databases_surface_is_project_admin_not_publisher -- --nocapture";
          };
          # B10 async-lane sharding battery (8 gates, marker ASYNC-SHARD NODE-LOSS OK) — reuses the
          # attic-cached `-p boatramp-server --features handlers` dep layer.
          boatrampMuslAsyncShardB10 = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers --lib";
            testFilter = "b10_async_shard_tests -- --nocapture";
            assertMarker = "ASYNC-SHARD NODE-LOSS OK";
          };
          # test-cluster grab-bag → the GLIBC crane leftovers (host-toolchain, like ci.yml):
          # s3-ingress cloud invariant-9 (the AWS/GCS/Azure policy builders — cloud SDK, musl-crypto
          # clash → glibc), and the robust-successor EXIT-CODE gates (no marker): blob-purge (two
          # packages in one invocation) + config-json (node + batteries boatramp). (ci.yml 4109-4356.)
          boatrampGlibcS3IngressCloudGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-server --features s3-ingress-gate-mutation,blob-upload-cloud --lib";
            testFilter = "s3_ingress::gate::battery::s3_ingress_scoped_and_sigv4_gate -- --nocapture";
            assertMarkers = [
              "9 invariants"
              "S3 INGRESS SCOPED+SIGV4 OK"
            ];
          };
          boatrampGlibcBlobPurgeGate = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-storage --features blob-purge-gate -p boatramp-server";
            testFilter = "blob_purge -- --nocapture";
          };
          boatrampGlibcConfigJsonNode = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp-node --lib";
            testFilter = "config_json -- --nocapture";
          };
          boatrampGlibcConfigJsonBoatramp = mkMuslScopedTest {
            useGlibc = true;
            cargoSelect = "-p boatramp --lib";
            testFilter = "config_json -- --nocapture";
          };

          # blob Dimension-0 tenancy-declaration gate — runs under the SAME server feature-union
          # `--lib` scope as test-server-features, so it REUSES that attic-cached dep layer; only the
          # gate + its 3 mutations are new work.
          boatrampMuslBlobDim0Gate = mkMuslScopedTest {
            cargoSelect = "-p boatramp-server --features handlers,oidc,mcp,compression,domain-verify-dns --lib";
            testFilter = "blob_dimension0_gate -- --nocapture";
            assertMarker = "BLOB DIMENSION-0 GATE OK";
            mutationEnv = "BOATRAMP_BLOBDIM0_MUTATION";
            mutations = [
              "undeclared_binds"
              "disabled_refused"
              "scoped_refused"
            ];
          };

          # ---- NixOS-VM real-path test framework ----------------------------
          # `mkBoatrampVmTest` (nix/vmtest.nix) institutionalizes VM-based
          # real-path verification — constrained-CPU benches, live-integration,
          # real-kernel features — as versioned, `nix build`-able flake checks,
          # extending the `nixos-service` pattern. See PLAN-nixos-vm-testing.md.
          vmtest = import ./nix/vmtest.nix {
            inherit pkgs lib;
            boatrampPackage = self'.packages.default;
            boatrampModule = inputs.self.nixosModules.default;
          };

          # First instance (#2 /media pool warm-floor): the pool-level load driver
          # (a faithful replica of boatramp-storage's `build_pool`; see its
          # Cargo.toml), built from the pinned toolchain and shipped into the VM.
          mediaLatencyDriver = rustPlatform.buildRustPackage {
            pname = "boatramp-media-latency-driver";
            version = "0.0.0";
            src = ./nix/vmtests/media-latency;
            cargoLock.lockFile = ./nix/vmtests/media-latency/Cargo.lock;
          };

          # Self-signed cert so the VM's postgres node can serve TLS (the faithful
          # prod shape: a cold connect pays a TLS handshake, which the warm floor
          # skips). `sslmode=require` encrypts without CA verification, so a
          # self-signed cert suffices for the bench.
          mediaLatencyPgCert =
            pkgs.runCommand "boatramp-media-latency-pg-cert" { nativeBuildInputs = [ pkgs.openssl ]; }
              ''
                mkdir -p $out
                openssl req -new -x509 -days 3650 -nodes -subj "/CN=pg" \
                  -out $out/server.crt -keyout $out/server.key
              '';

          # Build a single workspace INTEGRATION-TEST binary (crane, dependency-split +
          # cachix-cached like the clippy/musl derivations) and install it under a stable
          # name, so a `mkBoatrampVmTest` gate can ship + run the REAL test binary inside
          # the VM — the same test the host-runner CI job runs, just driven declaratively.
          # `cargo test … --no-run` compiles the `#[ignore]`d live/privileged tests in but
          # runs nothing at build time; the VM's testScript runs them (as root, against the
          # VM's real kernel/DBs). The dep layer is built once per (package,features) via
          # `buildDepsOnly` (a plain `--tests` build of the dummy workspace — no `--test
          # <name>`, which the dummy has no target for), so a code-only change reuses it.
          mkWorkspaceTestBin =
            {
              pname,
              package, # cargo `-p` target
              features, # comma-list for `--features`, or "" for none
              testName, # the `--test <name>` integration target (and the installed binary name)
              # The dependency layer's name: test binaries of ONE (package, features) that pass the
              # same `depsName` share a single dependency build. Default: per binary.
              depsName ? null,
            }:
            let
              featArgs = lib.optionalString (features != "") "--features ${features}";
              commonCrane = {
                inherit pname;
                version = "0.1.0";
                src = workspaceSrc;
                strictDeps = true;
                # pkg-config + openssl match the workspace clippy check; cmake + nasm cover
                # any aws-lc-rs (`tls`/`s3`) that a feature set drags in, exactly as the
                # all-features preflight job installs them.
                nativeBuildInputs = nativeBuildInputs ++ [
                  pkgs.cmake
                  pkgs.nasm
                ];
                inherit buildInputs;
              };
              depArgs = commonCrane // {
                pname = if depsName != null then depsName else "${pname}-deps";
                cargoExtraArgs = "-p ${package} ${featArgs} --tests";
              };
            in
            craneLib.mkCargoDerivation (
              commonCrane
              // {
                cargoArtifacts = craneLib.buildDepsOnly depArgs;
                doInstallCargoArtifacts = false;
                doCheck = false;
                buildPhaseCargoCommand = ''
                  cargo test -p ${package} ${featArgs} --test ${testName} --no-run --release --locked
                '';
                installPhaseCommand = ''
                  mkdir -p $out/bin
                  bin=$(find target/release/deps -maxdepth 1 -type f -perm -u+x \
                    -name '${testName}-*' ! -name '*.d' | head -n1)
                  if [ -z "$bin" ]; then
                    echo "mkWorkspaceTestBin(${pname}): no ${testName} test binary under target/release/deps" >&2
                    exit 1
                  fi
                  install -m755 "$bin" "$out/bin/${testName}"
                '';
              }
            );

          # The `--lib` sibling of `mkWorkspaceTestBin` above: same crane shape (a dep-only layer
          # built once per (package,features), then the real test binary compiled + installed
          # under a stable name), but for a VM-tranche gate whose ci.yml step runs
          # `cargo test -p <pkg> --features <feats> --lib -- <named tests...>` against a REAL
          # Postgres/MySQL rather than a `--test <name>` integration file (kv-sql-backend,
          # orm-tenancy-sqlx). Cargo names a `--lib` unit-test harness binary
          # `<crate_name_with_underscores>-<hash>` — `libCrateName` is that underscored prefix
          # (e.g. "boatramp_storage" for the `boatramp-storage` crate).
          mkWorkspaceLibTestBin =
            {
              pname,
              package,
              features,
              libCrateName,
              binName, # the SHORT name installed under $out/bin — what the VM's testScript invokes
            }:
            let
              featArgs = lib.optionalString (features != "") "--features ${features}";
              commonCrane = {
                inherit pname;
                version = "0.1.0";
                src = workspaceSrc;
                strictDeps = true;
                nativeBuildInputs = nativeBuildInputs ++ [
                  pkgs.cmake
                  pkgs.nasm
                ];
                inherit buildInputs;
              };
              depArgs = commonCrane // {
                pname = "${pname}-deps";
                cargoExtraArgs = "-p ${package} ${featArgs} --tests";
              };
            in
            craneLib.mkCargoDerivation (
              commonCrane
              // {
                cargoArtifacts = craneLib.buildDepsOnly depArgs;
                doInstallCargoArtifacts = false;
                doCheck = false;
                buildPhaseCargoCommand = ''
                  cargo test -p ${package} ${featArgs} --lib --no-run --release --locked
                '';
                installPhaseCommand = ''
                  mkdir -p $out/bin
                  # NEWEST by mtime, not just the first `find` happens to list: the dep-only
                  # layer's own dummy-sourced `--tests` build (buildDepsOnly) can leave a STALE
                  # same-named lib-test harness (compiled from crane's placeholder source, so it
                  # has ZERO real `#[test]`s) sitting in target/release/deps alongside the REAL
                  # one this derivation just compiled from the actual source — a bare `head -n1`
                  # on an unsorted listing can silently pick the stale stub (a binary that runs
                  # fine and reports "running 0 tests", not a build failure).
                  bin=$(find target/release/deps -maxdepth 1 -type f -perm -u+x \
                    -name '${libCrateName}-*' ! -name '*.d' -printf '%T@ %p\n' \
                    | sort -rn | head -n1 | cut -d' ' -f2-)
                  if [ -z "$bin" ]; then
                    echo "mkWorkspaceLibTestBin(${pname}): no ${libCrateName} lib-test binary under target/release/deps" >&2
                    exit 1
                  fi
                  install -m755 "$bin" "$out/bin/${binName}"
                '';
              }
            );

          # #3 (overlay tunneler R2) — the privileged TUN test binary (device + route +
          # embedded DNS + the systemd-resolved split-DNS path), shipped into the
          # `tunnel-tun` gate VM below.
          overlayTunnelTunTestBin = mkWorkspaceTestBin {
            pname = "boatramp-overlay-tunnel-tun-test";
            package = "boatramp-overlay-tunnel";
            features = "tun";
            testName = "tun_privileged";
          };

          # #7 (project export/import) — the live round-trip test binary, shipped into the
          # `export-import-live` gate VM below (which stands up the DBs + a docker daemon
          # it drives for the ephemeral pg_dump/pg_restore/mysqldump client containers).
          # `sql-delta-libsql` compiles in the two in-process libsql changeset true-delta gates
          # (single delta + multi-delta chain, each with its ≥2-site crafted-escape refusal), so
          # the merge gate runs them too — they are `#[cfg(feature = "sql-delta-libsql")]` and
          # previously ran only in the disabled capability workflow.
          projectExportTestBin = mkWorkspaceTestBin {
            pname = "boatramp-node-project-export-test";
            package = "boatramp-node";
            features = "project-export,sql-delta-libsql";
            testName = "project_export_roundtrip";
          };

          # v0.59.2 cross-node SOURCE-VERSION-INDEPENDENCE gate — the REAL boatramp-server
          # clone/stream + project-import handlers on a SOURCE + TARGET node, proving a managed-DB
          # `project sync` into an ABSENT dest lands cross-node against ANY source version. Shipped
          # into the SAME `export-import-live` VM (same DBs + docker daemon).
          projectSyncXnodeTestBin = mkWorkspaceTestBin {
            pname = "boatramp-node-project-sync-xnode-test";
            package = "boatramp-node";
            features = "project-export";
            testName = "project_sync_cross_node_source_independent_live";
          };

          # The construens self-heal live gates (preserve-live, existing-dest heal, restore-failure
          # atomicity) — the SAME pg server + docker daemon as the export/import suite, shipped into
          # the `export-import-live` gate VM below so the merge gate runs them too.
          construensSelfhealTestBin = mkWorkspaceTestBin {
            pname = "boatramp-node-construens-selfheal-test";
            package = "boatramp-node";
            features = "project-export";
            testName = "construens_selfheal_empty_mirror_live";
          };
          construensAtomicSwapTestBin = mkWorkspaceTestBin {
            pname = "boatramp-node-construens-atomic-swap-test";
            package = "boatramp-node";
            features = "project-export";
            testName = "construens_atomic_swap_live";
          };

          # The managed-database ROOT gates (cross-tenant isolation + the adoption / incarnation /
          # stale guards, the rls_session guard on Postgres and MySQL, Single-mode volume isolation
          # and reconcile stability) — the native container backend launching real pgvector / mysql
          # containers as root. Shipped into the `native-container-live` gate VM below; one shared
          # dependency layer.
          nativeContainerTestBins =
            map
              (
                testName:
                mkWorkspaceTestBin {
                  pname = "boatramp-node-${lib.replaceStrings [ "_" ] [ "-" ] testName}-test";
                  package = "boatramp-node";
                  features = "sql-postgres,sql-mysql";
                  depsName = "boatramp-node-native-container-test-deps";
                  inherit testName;
                }
              )
              [
                "tenant_isolation_live"
                "rls_session_live"
                "rls_session_mysql_live"
                "single_volume_live"
                "single_reconcile_live"
                "native_project_isolation_live"
                "native_db_relay_live"
                "orphan_replicas_native_live"
              ];

          # The native container backend's OWN live seam (boatramp-container `container_live`):
          # the one-shot `run_ephemeral` engine behind project export/import, the co-located
          # managed pgvector in both id-mapping modes, and the co-located managed-DB volume
          # isolation + legacy-adoption + F4 turnkey gates. Shipped into the same
          # `native-container-live` gate VM (root, a bridge, offline-fed images).
          containerLiveTestBin = mkWorkspaceTestBin {
            pname = "boatramp-container-live-test";
            package = "boatramp-container";
            features = "";
            depsName = "boatramp-container-live-test-deps";
            testName = "container_live";
          };
          # Per-port L2/L3 anti-spoof (tenant network isolation on the shared bridge), on a real
          # kernel with real nftables: the native container backend's veth twin and the VMM
          # backend's tap twin install the SAME production ruleset and must drop every spoof
          # shape while accepting exactly the two legitimate frames. Root + nftables + an
          # AF_PACKET injector (+ /dev/net/tun for the tap) — no KVM, no microVM boot. Shipped
          # into the same `native-container-live` gate VM.
          vethAntispoofTestBin = mkWorkspaceTestBin {
            pname = "boatramp-container-veth-antispoof-test";
            package = "boatramp-container";
            features = "";
            depsName = "boatramp-container-live-test-deps";
            testName = "veth_antispoof_live";
          };
          tapAntispoofTestBin = mkWorkspaceTestBin {
            pname = "boatramp-firecracker-tap-antispoof-test";
            package = "boatramp-firecracker";
            features = "embedded,backend";
            testName = "antispoof_live";
          };

          # The project-sync blob-transfer robustness gate (a mid-stream 503 ridden past), against a
          # real S3 store — shipped into the `sync-blob-robustness-live` gate VM below.
          syncBlobRobustnessTestBin = mkWorkspaceTestBin {
            pname = "boatramp-node-sync-blob-robustness-test";
            package = "boatramp-node";
            features = "project-export,s3";
            testName = "sync_blob_robustness_live";
          };

          # The exact Docker-Hub images the hermetic VM-tranche gates drive — pulled reproducibly
          # from the nix store as fixed-output derivations (digest + output hash both pinned) so
          # each VM can serve them from its own offline registry mirror with no internet. Shared
          # across every VM check that needs one of these (export-import-live, kv-sql-backend,
          # orm-tenancy-sqlx, boatramp-docker) — same pinned derivation, no re-fetch. SAME tags
          # the nightly host-runner jobs use:
          #   • pgvector/pgvector:pg16 — the pg16 server AND its pg_dump/pg_restore/psql client
          #   • postgres:16            — the version-probe psql client image
          #   • mysql:8.0              — the mysql server AND its mysqldump/mysql client
          #   • mysql:8.0-debian       — the mysqlbinlog-bearing client for the binlog true-delta
          #                              capture/replay (the Oracle-Linux `mysql:8.0` omits it)
          #   • alpine:3.20            — the boatramp-docker compute-net test-double image
          # Digests + hashes are produced with `nix run nixpkgs#nix-prefetch-docker`.
          exportImportImages = {
            pgvector = pkgs.dockerTools.pullImage {
              imageName = "pgvector/pgvector";
              imageDigest = "sha256:7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a";
              hash = "sha256-pCdu2IPv8DWKoh85Kzbixv12Xmn9QMWh04Io00CrUzY=";
              finalImageName = "pgvector/pgvector";
              finalImageTag = "pg16";
            };
            postgres = pkgs.dockerTools.pullImage {
              imageName = "postgres";
              imageDigest = "sha256:9e2cf6287f25c3151f4c9421ccce2b17f3e60061c111a29165e0d2cdd9ff0a97";
              hash = "sha256-R2bFd9dpDZ3vmP2uXouuWn7j3wt6Sr0h5DHRcffVlko=";
              finalImageName = "postgres";
              finalImageTag = "16";
            };
            mysql = pkgs.dockerTools.pullImage {
              imageName = "mysql";
              imageDigest = "sha256:7dcddc01f13bab2f15cde676d44d01f61fc9f99fe7785e86196dfc07d358ae2b";
              hash = "sha256-MKIVSoXyndEJFtQ0QV2ZLiHdNEH5OxuBbiN9WNqF5j8=";
              finalImageName = "mysql";
              finalImageTag = "8.0";
            };
            # The DEBIAN variant ships `mysqlbinlog` (absent from the Oracle-Linux `mysql:8.0`), used
            # by the binlog true-delta capture (`mysqlbinlog -R --raw`) + replay (`mysqlbinlog | mysql`).
            mysqlDebian = pkgs.dockerTools.pullImage {
              imageName = "mysql";
              imageDigest = "sha256:9382e4f6f7f013231049ab854de9d0810594d028f4237b67102acc7ade8e3a99";
              hash = "sha256-9nBCHhhjnBOXzxWojZRm53JYTnp8BGLDIoX+PzfAZ/A=";
              finalImageName = "mysql";
              finalImageTag = "8.0-debian";
            };
            alpine = pkgs.dockerTools.pullImage {
              imageName = "alpine";
              imageDigest = "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc";
              hash = "sha256-Un7bFCKUUsBqoEyT1v28F+HE6gqximz/eTMY4sSiWME=";
              finalImageName = "alpine";
              finalImageTag = "3.20";
            };
          };

          # kv-sql-backend VM tranche (ci.yml `test-kv-sql-backend`, ~3577-3830) — the REAL
          # Postgres + MySQL live gate batteries + their anti-hollow mutation loops. Each ci.yml
          # step's package+feature-set combo gets ONE `--lib` harness binary (reused across that
          # combo's "live battery" AND its "mutation loop" step — same binary, re-invoked with
          # `BOATRAMP_KVSQL_MUTATION=<x>` + a narrower name filter, exactly like the hosted job).
          kvsqlStoragePgTestBin = mkWorkspaceLibTestBin {
            pname = "boatramp-kvsql-storage-pg-test";
            package = "boatramp-storage";
            features = "sql,sql-postgres,shared-mode-gate-mutation,crownjewel-cas-gate-mutation";
            libCrateName = "boatramp_storage";
            binName = "kvsql-storage-pg";
          };
          kvsqlServerPgTestBin = mkWorkspaceLibTestBin {
            pname = "boatramp-kvsql-server-pg-test";
            package = "boatramp-server";
            features = "handlers,sql-postgres,shared-mode-gate-mutation";
            libCrateName = "boatramp_server";
            binName = "kvsql-server-pg";
          };
          kvsqlStorageMysqlTestBin = mkWorkspaceLibTestBin {
            pname = "boatramp-kvsql-storage-mysql-test";
            package = "boatramp-storage";
            features = "sql,sql-mysql,shared-mode-gate-mutation,crownjewel-cas-gate-mutation";
            libCrateName = "boatramp_storage";
            binName = "kvsql-storage-mysql";
          };

          # orm-tenancy-sqlx VM tranche (ci.yml `test-orm-tenancy-sqlx`, ~3113-3562) — every step
          # is a `--test <name>` integration binary (mkWorkspaceTestBin, no new helper needed),
          # byte-faithfully ported except the one no-live-DB step ("MySQL refusal + guard UNIT
          # tests") which needs no service and is left for a future crane-check batch.
          ormSqlxTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-sqlx-test";
            package = "boatramp-storage";
            features = "sql-postgres,sql-mysql";
            testName = "orm_tenant_isolation_sqlx_live";
          };
          ormRawsqlConfinementTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rawsql-confinement-test";
            package = "boatramp-storage";
            features = "sql-postgres,sql-mysql";
            testName = "rawsql_own_confinement";
          };
          ormRlsGucTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rls-guc-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "rls_guc_sqlx_live";
          };
          ormRlsNonownerTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rls-nonowner-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "managed_rls_nonowner_runtime_sqlx_live";
          };
          ormRlsSingleModeTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rls-single-mode-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "managed_rls_single_mode_sqlx_live";
          };
          ormRlsAdoptTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rls-adopt-test";
            package = "boatramp-node";
            features = "sql-postgres";
            testName = "rls_adopt_existing_db_live";
          };
          ormRlsEngageTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-rls-engage-test";
            package = "boatramp-node";
            features = "sql-postgres";
            testName = "rls_engage_live";
          };
          ormMigrateOwnerRoleTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-migrate-owner-role-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "migrate_owner_role_sqlx_live";
          };
          ormDynCredPgTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-dyncred-pg-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "dynamic_creds_ownership_sqlx_live";
          };
          ormDynCredMysqlTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-dyncred-mysql-test";
            package = "boatramp-storage";
            features = "sql-mysql";
            testName = "dynamic_creds_mysql_live";
          };
          ormMigrateRunnerPgTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-migrate-runner-pg-test";
            package = "boatramp-node";
            features = "sql-postgres,migrate";
            testName = "migrate_runner_sqlx_live";
          };
          ormRepairReconcileTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-repair-reconcile-test";
            package = "boatramp-node";
            features = "sql-postgres,migrate";
            testName = "repair_reconcile_pg_live";
          };
          ormMigrateFunctionTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-migrate-function-test";
            package = "boatramp-node";
            features = "sql-postgres,migrate";
            testName = "migrate_function_live";
          };
          ormMigrateRunnerMysqlTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-migrate-runner-mysql-test";
            package = "boatramp-node";
            features = "sql-mysql,migrate";
            testName = "migrate_runner_mysql_live";
          };
          ormDdlBuilderPgvectorTestBin = mkWorkspaceTestBin {
            pname = "boatramp-orm-ddl-builder-test";
            package = "boatramp-storage";
            features = "sql-postgres";
            testName = "ddl_builder_sqlx_live";
          };

          # boatramp-docker VM tranche (capability.yml `docker-compute-net`, ~1341-1470) — the
          # real-Docker-daemon compute-net + guest-log + managed-DB-volume-reclaim gates.
          dockerComputeNetTestBin = mkWorkspaceTestBin {
            pname = "boatramp-docker-compute-net-test";
            package = "boatramp-docker";
            features = "";
            testName = "docker_live";
          };
          # The database relay on the docker backend (docker-in-VM; flushes the ruleset at its end).
          dockerDbRelayTestBin = mkWorkspaceTestBin {
            pname = "boatramp-docker-db-relay-test";
            package = "boatramp-node";
            features = "sql-postgres,sql-mysql";
            testName = "db_relay_docker_live";
          };

          # Deleted / unclaimed replicas on the docker backend (incl. an unlabelled 0.79 container).
          dockerOrphanReplicasTestBin = mkWorkspaceTestBin {
            pname = "boatramp-docker-orphan-replicas-test";
            package = "boatramp-node";
            features = "sql-postgres,sql-mysql";
            testName = "orphan_replicas_docker_live";
          };

          dockerSingleReconcileTestBin = mkWorkspaceTestBin {
            pname = "boatramp-docker-single-reconcile-test";
            package = "boatramp-node";
            features = "sql-postgres";
            testName = "single_reconcile_docker_live";
          };
          # v0.79.0 item 5: compute HTTP readiness through the real gateway on the docker backend.
          dockerComputeReadinessTestBin = mkWorkspaceTestBin {
            pname = "boatramp-docker-compute-readiness-test";
            package = "boatramp-node";
            features = "";
            testName = "compute_readiness_docker_live";
          };

          # Shared builder for the reproducible, Nix-first OCI images. Both targets
          # ship the *same* batteries-included binary and differ only in runtime
          # posture: the base `container` runs as root so it can own a mounted state
          # volume when using the fs/SlateDB backends; `container-cloudflare` is meant
          # for remote state (R2 + KV), so it carries no volume and stays hardened as
          # non-root. `cacert` is included so the binary can reach R2/Cloudflare/ACME
          # over HTTPS; TLS typically terminates upstream, so it listens plain.
          mkImage =
            {
              pkg,
              user ? null,
              # Opt-in extra store paths layered on top of the lean base (the `*-debug`
              # variants pass `debugTools`). Empty for the lean default images, so those
              # stay byte-identical. `buildLayeredImage` dedups layers by store path, so a
              # debug image shares the app + cacert layers with the base.
              extraContents ? [ ],
            }:
            pkgs.dockerTools.buildLayeredImage {
              name = "boatramp";
              tag = "latest";
              contents = [
                pkg
                pkgs.cacert
              ]
              ++ extraContents;
              # The hardened non-root image (uid 65534) has no writable directory of
              # its own — its CWD `/` and `/tmp` are root-owned — so the filesystem
              # state backends (SlateDB kv / fs blobs) can't create their dirs and
              # `serve` exits with a kv permission error. Ship a world-writable `/data`
              # (1777, like `/tmp`) so the non-root binary has an ephemeral state dir;
              # durable state still belongs on a mounted volume (root image) or R2.
              extraCommands = "mkdir -p data && chmod 1777 data";
              config = {
                Entrypoint = [ "${lib.getExe pkg}" ];
                Cmd = [ "serve" ];
                ExposedPorts."8080/tcp" = { };
                Env = [
                  "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
                  "BOATRAMP_ADDR=0.0.0.0:8080"
                  # Filesystem state + HOME-relative caches (wasmtime compile cache)
                  # go under the world-writable `/data` so the non-root binary can
                  # write them. Durable state still belongs on a volume or R2.
                  "BOATRAMP_DATA_DIR=/data"
                  "HOME=/data"
                ];
                Labels = {
                  # GHCR auto-links a published package to its source repo via this label,
                  # so a release Actions push is never `denied` on an unlinked package (the
                  # v0.44.0 GHCR incident, where the migrated packages had to be hand-linked
                  # with Actions write access before the push would go through).
                  "org.opencontainers.image.source" = "https://github.com/BoatRamp/BoatRamp";
                  "org.opencontainers.image.title" = "boatramp";
                };
              }
              // lib.optionalAttrs (user != null) { User = user; };
            };

          # Opt-in debug toolset for the `*-debug` image variants (incident debugging +
          # basic profiling). Layered ON TOP of the SAME app + cacert layers, so pulling a
          # `-debug` image when the lean base is already resident fetches only these extra
          # layers. NEVER present in the lean default images. `gdb` is intentionally omitted
          # (its closure — python3 etc. — is the entire size premium; strace/ltrace cover
          # the common incident path); add it back here if interactive debugging is needed.
          debugTools = with pkgs; [
            busybox # ash shell + a broad basic-tool kit (ls/cat/grep/sed/vi/wget/netstat/…)
            bashInteractive # a real interactive bash
            coreutils # GNU coreutils (faithful behavior over the busybox applets)
            strace # syscall tracing
            ltrace # library-call tracing
            procps # ps / top / free / vmstat
            lsof # open files + sockets
          ];
        in
        {
          # Apply the rust-overlay so `pkgs.rust-bin` is available everywhere in
          # this module (devShell, package, hooks).
          _module.args.pkgs = import inputs.nixpkgs {
            inherit system;
            overlays = [
              (import inputs.rust-overlay)
              # MinIO is a dev-only, local S3 test double (`just minio`); it was
              # removed from nixos-unstable (abandoned upstream), so we source it from
              # the pinned `nixpkgs-minio` rev that still has it and clear its insecure
              # marker. Overlaying (not config.permittedInsecurePackages) keeps it
              # version-independent across main-nixpkgs bumps. Not in the build/release
              # path — only the devShell + the `just minio` recipe consume it.
              (
                _final: _prev:
                let
                  minioPkgs = import inputs.nixpkgs-minio { inherit system; };
                  clearInsecure =
                    p:
                    p.overrideAttrs (old: {
                      meta = (old.meta or { }) // {
                        knownVulnerabilities = [ ];
                      };
                    });
                in
                {
                  minio = clearInsecure minioPkgs.minio;
                  minio-client = minioPkgs.minio-client;
                }
              )
            ];
          };

          # ---- Packages ------------------------------------------------------
          # `perSystem` returns a plain attrset, so every package is one key of a
          # single `packages` definition (dotted + whole-attrset forms can't be
          # mixed). The Linux-only container image is merged in conditionally.
          packages = {
            # The single, batteries-included `boatramp` binary (server + CLI): every
            # backend is compiled in and selected at runtime (`--blobs`/`--kv`/`--tls`).
            default = boatrampBin;

            # The workspace integration-test binaries the NixOS-VM gates ship + run inside
            # the VM (nix/vmtest.nix + the `tunnel-tun` / `export-import-live` checks).
            # Exposed so a dev can `nix build` the exact test binary a gate runs, standalone
            # — the framework's "each is `nix build`-able standalone" ethos
            # (PLAN-nixos-vm-testing.md §Wiring).
            tunnel-tun-test-bin = overlayTunnelTunTestBin;
            project-export-test-bin = projectExportTestBin;

            # hetzner-k3s (ROADMAP #11 cluster bring-up): exposed so `nix build
            # .#hetzner-k3s` builds the exact binary the devshell ships, per system.
            hetzner-k3s = pkgs.callPackage ./nix/hetzner-k3s.nix { };

            # ---- Reproducible microVM kernel (`nix build .#vmlinux`) --------
            # The uncompressed `vmlinux` ELF the embedded VMM boots via
            # `linux-loader` (`Elf::load`). Built from **Firecracker's own microVM
            # kernel config** (pinned) rather than the full nixpkgs config: minimal,
            # **no modules, no debug_info** (so the vmlinux is a few MB, not ~380),
            # with virtio-mmio/blk/net + ext4 + 8250 console compiled IN — matching
            # the backend's `pci=off root=/dev/vda` + virtio-MMIO cmdline. This is the
            # artifact CI signs + ships as `boatramp-vmlinux` (PLAN-dynamic-config
            # S4). Base LTS 6.1 matches the config; bumped per release for CVE cadence.
            # NOTE: build + boot are validated in CI (.github/workflows/vmlinux.yml) —
            # they can't run on the dev host.
            vmlinux =
              let
                # The guest arch is this system's arch: x86_64-linux → an x86_64
                # kernel (the KVM embedded VMM); aarch64-linux → an arm64 kernel (the
                # macOS Virtualization.framework `vmm-vz` backend). MUST stay in lock-
                # step with the `boatramp-vmlinux` release flake (same nixpkgs pin +
                # config) so the shipped kernel == the boot-tested one.
                isArm = system == "aarch64-linux";
                fcArch = if isArm then "aarch64" else "x86_64";
                # Firecracker's published microVM guest config, pinned to a release.
                fcConfig = pkgs.fetchurl {
                  url = "https://raw.githubusercontent.com/firecracker-microvm/firecracker/v1.10.1/resources/guest_configs/microvm-kernel-ci-${fcArch}-6.1.config";
                  hash =
                    if isArm then
                      "sha256-yPuMNxRCeCh6aty1F8/TNZ9tsAhhgTcQCqenZxa9BmI="
                    else
                      "sha256-OR2NSY+J5Ws5G+XqSnUB68RObQlDMeyqve/tHaayipY=";
                };
                # x86_64: the **embedded rust-vmm VMM** advertises its virtio-MMIO
                # devices via the `virtio_mmio.device=<size>@<addr>:<irq>` **kernel
                # cmdline** (the legacy Firecracker discovery path). The stock config
                # ships `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES` OFF — the Firecracker
                # *binary* backend discovers over ACPI — so on the embedded path the
                # guest never sees `/dev/vda`. Enable it (additive; the ACPI path is
                # unaffected). aarch64: Virtualization.framework presents its virtio
                # devices via the guest **device tree** it generates, so no cmdline-
                # devices patch is needed (VIRTIO_MMIO + virtio-blk/net/console + ext4
                # are already =y); the config is used verbatim.
                config =
                  if isArm then
                    # aarch64/VZ: Virtualization.framework presents its virtio devices
                    # to the guest over a generic **PCIe host bridge (ECAM)**, not the
                    # cmdline virtio-mmio the Firecracker config targets — so the stock
                    # config (CONFIG_PCI off) finds no devices and never boots. Enable
                    # the generic PCIe host + virtio-pci so VZ's disk/net/console are
                    # discovered. (virtio-mmio stays on too, harmlessly.)
                    pkgs.runCommand "boatramp-vmlinux.config" { } ''
                      grep -vE '^(# )?CONFIG_(PCI|PCI_HOST_GENERIC|PCI_HOST_COMMON|PCI_ECAM|VIRTIO_PCI)( is not set|=)' \
                        ${fcConfig} > "$out"
                      {
                        echo CONFIG_PCI=y
                        echo CONFIG_PCI_HOST_COMMON=y
                        echo CONFIG_PCI_HOST_GENERIC=y
                        echo CONFIG_PCI_ECAM=y
                        echo CONFIG_VIRTIO_PCI=y
                      } >> "$out"
                    ''
                  else
                    pkgs.runCommand "boatramp-vmlinux.config" { } ''
                      sed 's/# CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES is not set/CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y/' \
                        ${fcConfig} > "$out"
                    '';
                # x86_64: the embedded VMM boots the uncompressed `vmlinux` ELF (via
                # linux-loader's `Elf::load`). aarch64: VZLinuxBootLoader boots the raw
                # arm64 `Image` (arch/arm64/boot/Image). nixpkgs only keeps `vmlinux`
                # for MODULAR kernels; CONFIG_MODULES is off here, so copy the kernel
                # image out of the exported build dir (`$buildRoot`) ourselves.
                kernelRel = if isArm then "arch/arm64/boot/Image" else "vmlinux";
                kernelName = baseNameOf kernelRel;
                micro =
                  (pkgs.linuxManualConfig {
                    inherit (pkgs.linux_6_1) version src;
                    configfile = config;
                    allowImportFromDerivation = true;
                    # `linuxManualConfig`'s configurePhase runs `make oldconfig`,
                    # which non-interactively expands a partial config: the aarch64
                    # PCI options appended above pull in their `select`ed sub-options
                    # with defaults, so no strict "verbatim" check applies here
                    # (that lives in the higher-level `buildLinux`, not this path).
                  }).overrideAttrs
                    (old: {
                      # nixpkgs marks kernels `requiredSystemFeatures = ["big-parallel"]`,
                      # but the stock nix-darwin `linux-builder` (the only aarch64-linux
                      # builder on a Mac dev host) advertises no features, so the build
                      # can't be scheduled there. This minimal microVM kernel builds fine
                      # without the hint (it's a scheduling gate, not a correctness one,
                      # and doesn't affect the output bytes), so drop it — CI's native
                      # aarch64 runner is unaffected.
                      requiredSystemFeatures = [ ];
                      postInstall = (old.postInstall or "") + ''
                        cp "$buildRoot/${kernelRel}" "$out/${kernelName}"
                      '';
                    });
              in
              # `micro.dev or micro`: linuxManualConfig may not expose a `dev` output,
              # so fall back to the default output and locate the kernel image. The
              # output is always named `vmlinux` (the generic "kernel" artifact); for
              # aarch64 it is a raw arm64 Image, for x86_64 an uncompressed ELF.
              pkgs.runCommand "boatramp-vmlinux" { } ''
                mkdir -p "$out"
                v="$(find ${micro} ${micro.dev or micro} -name ${kernelName} -type f 2>/dev/null | head -1)"
                if [ -z "$v" ]; then
                  echo "kernel image (${kernelName}) not found in kernel outputs:" >&2
                  find ${micro} ${micro.dev or micro} -maxdepth 2 >&2 || true
                  exit 1
                fi
                cp "$v" "$out/vmlinux"
              '';

            # ---- Web console (`nix build .#console`) ------------------------
            # Built in the `let` block above (`consolePackage`) so `mkBoatramp`
            # can also stage its `dist` into the binary for the default `console`
            # feature; exposed here as its own package for standalone builds.
            console = consolePackage;
          }
          # ---- Container images -------------------------------------------
          # `dockerTools` builds *Linux* images, so these are Linux-only (built in
          # CI / on a Linux host; CF needs `x86_64-linux`). Both targets ship the
          # same batteries-included binary via `mkImage` (above) and differ only in
          # runtime posture:
          #
          #   nix build .#container             root, for a writable state volume (fly.io)
          #   nix build .#container-cloudflare  non-root, for remote state (R2 + KV)
          # The cluster (HA / Raft) image is still built from source by
          # `boatramp cloudflare`'s generated recipe; these are the single-instance
          # bases.
          // lib.optionalAttrs pkgs.stdenv.isLinux {
            # The fully-static musl + jemalloc binary that backs the OCI images,
            # exposed on its own (`nix build .#boatramp-static`) so it can be used
            # directly — e.g. the benchmark harness runs it head-to-head with the
            # glibc `default` binary and the field.
            boatramp-static = boatrampMuslBin;

            # Base image: runs as root so it can own a mounted state volume (e.g. a
            # fly.io volume) when using the fs/SlateDB backends. Ships the static
            # musl + jemalloc binary — no glibc/loader closure, and jemalloc keeps
            # the concurrency throughput musl's own malloc would throw away.
            container = mkImage { pkg = boatrampMuslBin; };
            # Debug swap-in of the base image: identical app + entrypoint + Env, plus the
            # `debugTools` (shell + strace/ltrace/procps/lsof). Pushed as `:<tag>-debug`, so
            # it is a drop-in you swap the tag to during an incident, then swap back. Opt-in
            # only — never the default.
            container-debug = mkImage {
              pkg = boatrampMuslBin;
              extraContents = debugTools;
            };
            # Cloudflare image: the same static binary, configured for remote state
            # (R2 + KV) at runtime, so it needs no volume and stays hardened as
            # non-root.
            container-cloudflare = mkImage {
              pkg = boatrampMuslBin;
              user = "65534:65534";
            };
            # Debug swap-in of the cloudflare (non-root) image — the variant most likely to
            # need in-cluster debugging. Same `debugTools`, same non-root uid.
            container-cloudflare-debug = mkImage {
              pkg = boatrampMuslBin;
              user = "65534:65534";
              extraContents = debugTools;
            };
          };

          # ---- Runnable app (`nix run . -- serve|sync|build`) ----------------
          apps.default.program = lib.getExe' self'.packages.default "boatramp";

          # ---- Dev shell -----------------------------------------------------
          devShells.default = pkgs.mkShell {
            # Installs the git hooks (see `pre-commit.settings.hooks` below) when
            # the shell is entered.
            inputsFrom = [ config.pre-commit.devShell ];

            nativeBuildInputs = [
              pkgs.pkg-config
              pkgs.cmake # aws-lc-rs, built when using `--features s3`
            ];
            buildInputs = [ pkgs.openssl ];

            packages = [
              rustToolchain
              pkgs.just
              # GitHub CLI: releases, PRs, and watching Actions runs (`gh run watch`).
              pkgs.gh
              # fly.io CLI: deploy the docs app + manage its secrets/certs.
              pkgs.flyctl
              # Cluster bring-up (ROADMAP #11): the generic "bring up a boatramp cluster"
              # tooling, owned by the platform so every boatramp app reuses it instead of
              # re-adding it to its own devshell. `hetzner-k3s` provisions the k3s cluster on
              # Hetzner Cloud; `kubectl` talks to it + installs the operator. Runbook:
              # docs/src/how-to/cluster-on-hetzner.md.
              pkgs.kubectl
              # helm: hetzner-k3s v2 + the operator install both require it (a consuming
              # app had to layer `nixpkgs#kubernetes-helm` by hand — surface it here).
              pkgs.kubernetes-helm
              (pkgs.callPackage ./nix/hetzner-k3s.nix { })
              pkgs.cargo-watch
              pkgs.cargo-nextest
              pkgs.cargo-deny
              # cargo-zigbuild + zig: cross-compile / cross-clippy the workspace to
              # the `*-unknown-linux-musl` targets (the shipped OCI images + Linux
              # release binaries) from any host, and reproduce the CI `musl-clippy`
              # gate locally — `cargo-zigbuild clippy --all-features --target
              # x86_64-unknown-linux-musl` — so Linux-gated (`#[cfg(target_os = "linux")]`)
              # code is lintable on macOS instead of surfacing only in nightly CI.
              pkgs.cargo-zigbuild
              pkgs.zig
              pkgs.taplo
              pkgs.nixfmt
              # WebAssembly component tooling for the `handlers` engine.
              pkgs.wasm-tools
              # Playwright MCP (browser e2e / live-serve diagnosis): the stdio MCP server with a
              # Nix-pinned, version-matched Chromium baked in via PLAYWRIGHT_BROWSERS_PATH — no npm
              # `playwright install` download, fully reproducible. The Claude Code MCP (gitignored
              # `.mcp.json`) launches it via `nix develop --command playwright-mcp`.
              pkgs.playwright-mcp
              # Node.js for the JS function template's `jco componentize` build
              # (`boatramp function build` fetches a version-pinned `jco` via npx) AND the Connect
              # Web/TypeScript client codegen (PLAN-connect-grpc IU-5): `just codegen` runs
              # `npm ci` + `buf generate` with the exact-pinned `@bufbuild/protoc-gen-es` from
              # `clients/ts/package-lock.json`.
              pkgs.nodejs
              # Connect / gRPC-web client codegen (PLAN-connect-grpc §9 / IU-5): `buf` drives the
              # multi-language client generation (the Web/TS connect-es client day-one; the
              # Go/Swift/Kotlin/Python one-liners), and `protobuf` provides the `protoc` that the
              # Rust `prost-build` codegen (`tools/connect-codegen`) shells out to. Pinned via
              # flake.lock, so `just codegen` is reproducible (regenerate twice ⇒ identical bytes).
              pkgs.buf
              pkgs.protobuf
              # uv for the Python function template's `componentize-py` build
              # (`boatramp function build` runs it version-pinned via `uvx`).
              pkgs.uv
              # Local S3-compatible server for exercising the s3 backend.
              pkgs.minio
              pkgs.minio-client
              # curl: MinIO readiness probe in the CI s3 step (the host-mode
              # runner's bare step shell lacks it). (iproute2 for the gateway
              # probe is Linux-only — appended below.)
              pkgs.curl
              # sqld (the libsql server) for the cluster path of the handler
              # `sql` backend. `just sqld` starts it and prints the test URLs.
              pkgs.sqld
              # Pebble + its challenge test server: a local ACME CA for the
              # DNS-01 wildcard-cert integration test (`just acme-dns-e2e`).
              # Pinned to >= 2.10.0 (see the `pebble` override above) so the CA
              # emits the tokenless `dns-persist-01` challenge the regression gate
              # exercises.
              pebble
              # The documentation site (docs/book.toml) is built with mdBook.
              pkgs.mdbook
              # Web console (crates/boatramp-console): the Yew (CSR) Wasm SPA is
              # built with Trunk + the standalone Tailwind CLI (Node-free). The
              # `wasm-bindgen-cli` version MUST match the `wasm-bindgen` crate
              # pinned in that crate's Cargo.toml — bump together.
              pkgs.trunk
              pkgs.wasm-bindgen-cli
              pkgs.tailwindcss
            ]
            # iproute2 (the CI s3 step's default-gateway probe) is Linux-only, so
            # it must not be in the cross-platform set or `nix develop` breaks on
            # macOS.
            ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.iproute2 ]
            # macOS `compute build` for the `vmm-vz` backend: `e2fsprogs` provides
            # the `mke2fs -d` the OCI→ext4 rootfs build shells out to. (`zig` — also
            # used here to cross-compile the aarch64 guest `vminit`,
            # boatramp-firecracker `build.rs` — is now in the cross-platform set above
            # for cargo-zigbuild.) Linux builds the init with native `cc` and ships
            # its own `mke2fs`, so neither is needed there.
            ++ lib.optionals pkgs.stdenv.isDarwin [
              pkgs.e2fsprogs
            ];

            RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
            # libclang for bindgen (aws-lc-rs) when building `--features s3`.
            LIBCLANG_PATH = lib.makeLibraryPath [ pkgs.llvmPackages.libclang.lib ];
            # Point `prost-build` (the Connect client codegen, tools/connect-codegen) at the pinned
            # protoc so `just codegen` never picks up a stray system protoc.
            PROTOC = "${pkgs.protobuf}/bin/protoc";
            # NixOS cannot exec npm's generic-Linux wizer prebuilt, so on Linux point jco at the
            # patched copy of the SAME pinned binary (see `jcoWizer` above); `function build` passes
            # it as `jco componentize --wizer-bin`. macOS runs npm's darwin prebuilt unchanged.
            env = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
              BOATRAMP_JCO_WIZER_BIN = "${jcoWizer}/bin/wizer";
            };

            shellHook = ''
              echo "boatramp dev shell ready — run 'just' to list tasks."
            '';
          };

          # ---- Formatter (`nix fmt`) ----------------------------------------
          formatter = pkgs.nixfmt;

          # ---- Checks (`nix flake check`) -----------------------------------
          # Clippy runs via crane (vendored, offline-capable) rather than the
          # git-hooks `clippy` hook, which can't resolve the registry in the
          # check sandbox. The pre-commit hooks below still run as a check too.
          #
          # On Linux, a `nixosTest` boots a VM with `services.boatramp.enable`
          # (via the module + overlay) and asserts the hardened unit starts + binds.
          # It's a real VM build, so it's a Linux-only / CI check (macOS builders
          # can't run it).
          checks = {
            clippy = workspaceClippy;

            # NixOS module eval gate (Gap B + S1). Pure eval — no VM — so it runs on the
            # macOS builder too: evaluate `services.boatramp` in several compute shapes
            # and assert the firewall admits the shim traffic on the boatramp compute
            # bridges (static `br-boatramp` + per-project docker `boatramp-` prefix),
            # scoped to those bridges and NOT the broad `br-+`; that the DEFAULT is
            # port-scoped to the ports AUTO-DERIVED from `computeShimUrls` (least
            # privilege — no hand-listing); that those URLs are ALSO fed to the server as
            # env; that `computeTrustBridges` opts out to a bare-protocol accept using a
            # VALID `meta l4proto tcp` match (NOT a bare `tcp`, the M1 regression); that a
            # DOCKER-ONLY node (`compute = false` + `computeShimUrls`) STILL gets both the
            # admit rule and the exported shim env (the v0.69.1 ungating — the docker backend
            # needs no cap/sandbox relaxation); and that it opens/exports nothing with neither
            # compute nor shim config. The dedicated
            # `compute-firewall-nft-ruleset` check (Linux-only, below) then REALIZES the
            # nft ruleset through `nft --check`. Forced at `nix flake check` eval time via
            # the `assert`, so `--no-build` still catches a regression.
            compute-firewall-eval =
              let
                cfgOf =
                  {
                    compute,
                    shimUrls ? { },
                    shimPorts ? [ ],
                    trustBridges ? false,
                    nftables ? false,
                    dbRelay ? false,
                    docker ? false,
                  }:
                  (inputs.nixpkgs.lib.nixosSystem {
                    system = "x86_64-linux";
                    modules = [
                      inputs.self.nixosModules.default
                      {
                        nixpkgs.hostPlatform = "x86_64-linux";
                        networking.nftables.enable = nftables;
                        virtualisation.docker.enable = docker;
                        services.boatramp = {
                          enable = true;
                          inherit compute;
                          computeShimUrls = shimUrls;
                          computeShimPorts = shimPorts;
                          computeTrustBridges = trustBridges;
                          inherit dbRelay;
                          # Stub package so reading the generated unit (serviceConfig.Environment)
                          # evaluates without the boatramp overlay — this is a pure eval, never built.
                          package = pkgs.writeShellScriptBin "boatramp" "";
                          configFile = pkgs.writeText "boatramp.cfg" ''(serve: (addr: "127.0.0.1:8080"))'';
                        };
                      }
                    ];
                  }).config;
                fwOf = args: (cfgOf args).networking.firewall;
                envOf = args: (cfgOf args).systemd.services.boatramp.serviceConfig.Environment or [ ];

                shims = {
                  sql = "http://172.17.0.1:8083";
                  kv = "http://0.0.0.0:8084";
                };
                # DEFAULT: shim URLs set, no explicit ports/trust → port-scoped from the URLs.
                defIpt = fwOf {
                  compute = true;
                  shimUrls = shims;
                };
                defNft = fwOf {
                  compute = true;
                  shimUrls = shims;
                  nftables = true;
                };
                defEnv = envOf {
                  compute = true;
                  shimUrls = shims;
                };
                # TRUST opt-out (both backends) — the bare-protocol path (M1).
                trustNft = fwOf {
                  compute = true;
                  trustBridges = true;
                  nftables = true;
                };
                trustIpt = fwOf {
                  compute = true;
                  trustBridges = true;
                };
                # EMPTY: compute on, no shim config, no trust → open nothing.
                emptyIpt = fwOf { compute = true; };
                emptyNft = fwOf {
                  compute = true;
                  nftables = true;
                };
                # DOCKER-ONLY (v0.69.1 gap fix): compute OFF but shim URLs set → the shims
                # must still be configured (env) AND the firewall must still admit them on the
                # boatramp bridges. The docker backend needs no cap/sandbox relaxation, so
                # `compute = false` must NOT make this turnkey feature inert.
                dockerIpt = fwOf {
                  compute = false;
                  shimUrls = shims;
                };
                dockerNft = fwOf {
                  compute = false;
                  shimUrls = shims;
                  nftables = true;
                };
                dockerEnv = envOf {
                  compute = false;
                  shimUrls = shims;
                };
                # The database relay (its own unit, its port range on the compute bridges).
                relayArgs = {
                  compute = true;
                  dbRelay = true;
                };
                relayIpt = fwOf relayArgs;
                relayNft = fwOf (relayArgs // { nftables = true; });
                relayEnv = envOf relayArgs;
                relayUnit = (cfgOf relayArgs).systemd.services.boatramp-db-relay;
                # Compute OFF, nothing set.
                offIpt = fwOf { compute = false; };
                offEnv = envOf { compute = false; };
                # Docker-only (a local daemon, no native compute, no shim URLs): the relay runs.
                dockerRelayArgs = {
                  compute = false;
                  docker = true;
                  dbRelay = true;
                };
                dockerRelayCfg = cfgOf dockerRelayArgs;
                dockerRelayIpt = fwOf dockerRelayArgs;
                dockerRelayEnv = envOf dockerRelayArgs;
                # No compute at all, relay option on: no unit, and the server is told it is off.
                noHostRelayArgs = {
                  compute = false;
                  dbRelay = true;
                };
                noHostRelayCfg = cfgOf noHostRelayArgs;
                noHostRelayEnv = envOf noHostRelayArgs;

                has = hay: needle: lib.hasInfix needle hay;
                a = lib.asserts.assertMsg;
                assertions = [
                  # --- Default (auto-derived, port-scoped) iptables ---
                  (a (has defIpt.extraCommands "-i br-boatramp ") "default: iptables rule must match br-boatramp")
                  (a (has defIpt.extraCommands "-i boatramp-+ ") "default: iptables rule must match the docker boatramp- prefix")
                  (a (!has defIpt.extraCommands "-i br-+ ") "default: must NOT trust all br-+")
                  (a (!has defIpt.extraCommands "-i br+ ") "default: must NOT trust all br+")
                  # Ports AUTO-DERIVED from the shim URLs (8083 from sql, 8084 from kv) WITHOUT
                  # the operator hand-listing computeShimPorts.
                  (a (has defIpt.extraCommands "--dports 8083,8084") "default: must auto-derive the shim ports from computeShimUrls")
                  # --- The SAME URLs feed the server as env (single source) ---
                  (a (lib.elem "BOATRAMP_COMPUTE_SQL_SHIM_URL=http://172.17.0.1:8083" defEnv) "default: must export the sql shim URL to the server env")
                  (a (lib.elem "BOATRAMP_COMPUTE_KV_SHIM_URL=http://0.0.0.0:8084" defEnv) "default: must export the kv shim URL to the server env")
                  # --- Default nftables: valid port-scoped match, boatramp-scoped ---
                  (a (has defNft.extraInputRules ''iifname "br-boatramp" tcp dport { 8083, 8084 } accept'') "default(nft): must be a valid port-scoped match on br-boatramp")
                  (a (has defNft.extraInputRules ''iifname "boatramp-*" tcp dport'') "default(nft): must match the docker boatramp-* glob")
                  (a (!has defNft.extraInputRules ''iifname "br-*"'') "default(nft): must NOT trust all br-*")
                  # --- Trust opt-out: VALID bare-protocol match (M1 regression guard) ---
                  (a (has trustNft.extraInputRules ''iifname "boatramp-*" meta l4proto tcp accept'') "trust(nft): must use the valid `meta l4proto tcp` match")
                  # The old bug — a bare `tcp` match — must NOT appear (this would have failed on the pre-fix code).
                  (a (
                    !has trustNft.extraInputRules ''boatramp-*" tcp accept''
                  ) "trust(nft): must NOT emit a bare `tcp` match (invalid nft)")
                  (a (
                    !has trustNft.extraInputRules ''br-boatramp" tcp accept''
                  ) "trust(nft): must NOT emit a bare `tcp` match (invalid nft)")
                  (a (has trustIpt.extraCommands "-i boatramp-+ -p tcp -j nixos-fw-accept") "trust(ipt): must accept all TCP on the boatramp bridges")
                  # --- Docker-only (compute OFF + shim URLs): the v0.69.1 ungating ---
                  # The firewall admit rule must fire WITHOUT `compute` (the docker backend
                  # needs no cap/sandbox relaxation), on both backends, port-scoped as usual.
                  (a (has dockerIpt.extraCommands "-i boatramp-+ ") "docker-only: iptables admit rule must fire without compute")
                  (a (has dockerIpt.extraCommands "-i br-boatramp ") "docker-only: iptables rule still lists br-boatramp (harmless when absent)")
                  (a (has dockerIpt.extraCommands "--dports 8083,8084") "docker-only: must auto-derive the shim ports without compute")
                  (a (has dockerNft.extraInputRules ''iifname "boatramp-*" tcp dport { 8083, 8084 } accept'') "docker-only(nft): port-scoped admit rule must fire without compute")
                  # The SAME URLs must also feed the server env without compute.
                  (a (lib.elem "BOATRAMP_COMPUTE_SQL_SHIM_URL=http://172.17.0.1:8083" dockerEnv) "docker-only: must export the sql shim URL to the server env without compute")
                  (a (lib.elem "BOATRAMP_COMPUTE_KV_SHIM_URL=http://0.0.0.0:8084" dockerEnv) "docker-only: must export the kv shim URL to the server env without compute")
                  # --- Empty / off: open nothing, export nothing (unchanged) ---
                  (a (!has emptyIpt.extraCommands "boatramp") "empty: no shim config ⇒ no iptables compute rule")
                  (a (!has emptyNft.extraInputRules "boatramp") "empty: no shim config ⇒ no nft compute rule")
                  (a (!has offIpt.extraCommands "boatramp") "no-compute: firewall must not touch the compute bridges")
                  (a (
                    offEnv == [ "BOATRAMP_COMPUTE_DB_RELAY=false" ]
                  ) "no-compute, nothing set: no shim env, and the server is told the relay is off")
                  # --- A docker-only node gets the relay: unit, env and firewall from ONE condition ---
                  (a (dockerRelayCfg.systemd.services ? boatramp-db-relay) "docker-only: the relay unit runs")
                  (a (lib.elem "BOATRAMP_COMPUTE_DB_RELAY_SOCKET=/run/boatramp-db-relay/control.sock" dockerRelayEnv) "docker-only: the server pushes to the relay unit")
                  (a (has dockerRelayIpt.extraCommands "-i boatramp-+ -p tcp -m multiport --dports 15432:15531") "docker-only: the relay range is opened on the docker bridges")
                  (a (!(noHostRelayCfg.systemd.services ? boatramp-db-relay)) "no compute host: no relay unit")
                  (a (lib.elem "BOATRAMP_COMPUTE_DB_RELAY=false" noHostRelayEnv) "no compute host: the server never self-runs a relay")
                  # --- The database relay: its range on the bridges, its unit, its socket ---
                  (a (has relayIpt.extraCommands "-i boatramp-+ -p tcp -m multiport --dports 15432:15531") "relay(ipt): the relay range on the boatramp bridges")
                  (a (has relayNft.extraInputRules ''iifname "br-boatramp" tcp dport { 15432-15531 } accept'') "relay(nft): the relay range on br-boatramp")
                  (a (lib.elem "BOATRAMP_COMPUTE_DB_RELAY_SOCKET=/run/boatramp-db-relay/control.sock" relayEnv) "relay: the server is told the relay unit's socket")
                  (a (has relayUnit.serviceConfig.ExecStart "__db-relay --control /run/boatramp-db-relay/control.sock") "relay: its own unit runs the relay")
                  (a (
                    relayUnit.restartIfChanged == false
                  ) "relay: a configuration switch leaves the relay (and its sessions) running")
                  (a (lib.elem "/var/lib/boatramp/compute/dbsock" relayUnit.serviceConfig.BindPaths) "relay: it may create the projects' database sockets")
                  (a (lib.elem "/var/lib/boatramp:ro" relayUnit.serviceConfig.TemporaryFileSystem) "relay: it sees no other part of the data directory")
                  (a (
                    relayUnit.serviceConfig.User == "boatramp-relay"
                  ) "relay: it runs as its own user, not the server's")
                  (a (has relayUnit.serviceConfig.ExecStart "--group-access") "relay: its control socket is group-accessible")
                  (a (relayUnit.serviceConfig.RestrictNamespaces == true) "relay: it creates no namespace")
                  (a (lib.elem "CAP_NET_BIND_SERVICE" relayUnit.serviceConfig.AmbientCapabilities) "relay: it may hold a privileged relay range")
                ];
              in
              assert lib.all (x: x) assertions;
              pkgs.runCommand "boatramp-compute-firewall-eval" { } ''
                echo "services.boatramp compute-firewall module assertions passed" > $out
              '';
          }
          // lib.optionalAttrs pkgs.stdenv.isLinux {
            # Compile-lint the whole feature matrix for the shipped musl target — the
            # backstop against a musl-only build break reaching a release tag.
            musl-clippy = boatrampMuslClippy;

            # PLAN-ci-nix-native Phase 1 (proof-of-concept): the lean fs+slatedb test lane
            # run on the shipped musl target as a crane check (see boatrampMuslLeanTest).
            test-lean = boatrampMuslLeanTest;
            # Phase-1 scoped pure-job checks (libsql, sandbox-safe) — see mkMuslScopedTest.
            test-gdc-target = boatrampMuslGdcTest;
            test-target-plain-wasm = boatrampMuslPlainWasmTest;
            test-rawsql-own-confinement = boatrampMuslRawsqlTest;
            # The server feature-union lane + anti-silent-drop floor (the bulk of the gate).
            test-server-features = boatrampMuslServerFeaturesTest;
            test-handlers = boatrampMuslHandlersTest;
            test-orm-tenancy = boatrampMuslOrmTenancyTest;
            test-handlers-sql = boatrampMuslHandlersSqlGate;
            test-ondemand-tls = boatrampMuslOnDemandTlsGate;
            test-tcp-listener = boatrampMuslTcpListenerGate;
            test-engine-gates = boatrampMuslEngineGates;
            test-session-egress = boatrampMuslSessionEgressGate;
            test-admin-live = boatrampMuslAdminLiveGate;
            test-session-live = boatrampMuslSessionLiveGate;
            test-tcp-egress = boatrampMuslTcpEgressGates;
            test-egress-register = boatrampMuslEgressRegisterGate;
            test-wildcard-server = boatrampMuslWildcardServer;
            test-wildcard-core = boatrampMuslWildcardCore;
            # GLIBC-native host-toolchain gate (musl teardown SIGSEGVs; run on the host).
            test-slatedb-wal-recovery = boatrampGlibcSlatedbWal;
            # test-name-allowlist small-crate slices (core/container/G6).
            test-name-allowlist-core = boatrampMuslNameAllowlistCore;
            test-name-allowlist-core-authz = boatrampMuslNameAllowlistCoreAuthz;
            test-name-allowlist-container = boatrampMuslNameAllowlistContainer;
            test-name-allowlist-server = boatrampMuslNameAllowlistServer;
            # G6 escape-hatch containment — a PURE function test (corrected: no live Postgres
            # needed, see the comment on boatrampMuslNameAllowlistG6 above), crane not VM.
            test-name-allowlist-g6 = boatrampMuslNameAllowlistG6;
            # kv-sql-backend's no-DB battery (ci.yml's "kv-sql no-DB gates" step) — closes the
            # VM-tranche gap: test-kv-sql-backend (VM) now has a clean crane sibling for its
            # zero-live-service half, so the ci.yml job can flip as a clean crane+VM split.
            test-kv-sql-nodb-core = boatrampMuslKvSqlNoDbCore;
            test-kv-sql-nodb-sqlite = boatrampMuslKvSqlNoDbSqlite;
            test-kv-sql-nodb-server = boatrampMuslKvSqlNoDbServer;
            test-kv-sql-nodb-types = boatrampMuslKvSqlNoDbTypes;
            test-token-offline-mint = boatrampMuslTokenOfflineMint;
            # Mutation "has-teeth" gate pattern (first of ~20) — the inverted assert-fail seam.
            test-mut-record-verify = boatrampMuslRecordVerifyGate;
            # The remaining *-gate-mutation has-teeth gates (ci.yml ~442-1783), grouped per feature set.
            test-mut-gateway-extmethod = boatrampMuslGatewayExtMethodGates;
            test-mut-compute-shim = boatrampMuslComputeShimGates;
            test-mut-compute-messaging = boatrampMuslComputeMessagingGate;
            test-mut-issuer-sysp-server = boatrampMuslIssuerSyspServerGates;
            test-mut-sysp-core = boatrampMuslSyspCoreGates;
            test-mut-consumer-scope = boatrampMuslConsumerScopeGate;
            test-mut-default-scope-core = boatrampMuslDefaultScopeCore;
            test-mut-default-scope-server = boatrampMuslDefaultScopeServer;
            test-mut-default-scope-storage = boatrampMuslDefaultScopeStorage;
            test-mut-blob-fault = boatrampMuslBlobFaultGate;
            test-mut-blob-list = boatrampMuslBlobListGate;
            test-mut-pass = boatrampMuslPassGate;
            test-mut-blob-perproject = boatrampMuslBlobPerProjectGate;
            test-mut-blob-dim0 = boatrampMuslBlobDim0Gate;
            test-conformance-markers = boatrampMuslConformanceMarkers;
            test-requires-admission = boatrampMuslRequiresAdmission;
            test-tenancy-strict = boatrampMuslTenancyStrict;
            # test-cluster grab-bag → the s3/blob NAME-encoded has-teeth gates (Batch 3b).
            test-mut-s3-ingress = boatrampMuslS3IngressGate;
            test-mut-blob-upload = boatrampMuslBlobUploadGate;
            test-mut-s3-sealed-cred = boatrampGlibcS3SealedCredGate;
            test-mut-blob-migrate = boatrampGlibcBlobMigrateGate;
            test-mut-blob-drain = boatrampGlibcBlobDrainGate;
            test-mut-blob-fallback = boatrampGlibcBlobFallbackGate;
            test-managed-db-declare = boatrampMuslManagedDbDeclare;
            test-managed-db-authz = boatrampMuslManagedDbAuthz;
            test-async-shard-b10 = boatrampMuslAsyncShardB10;
            test-s3-ingress-cloud = boatrampGlibcS3IngressCloudGate;
            test-blob-purge = boatrampGlibcBlobPurgeGate;
            test-config-json-node = boatrampGlibcConfigJsonNode;
            test-config-json-boatramp = boatrampGlibcConfigJsonBoatramp;

            # M1: REALIZE the compute firewall's nft ruleset and validate it with
            # `nft --check` (not just a string assertion) — closing the gap that let an
            # invalid bare-`tcp` match pass the string-only eval. Linux-only (needs the
            # `nft` netfilter userspace + a throwaway netns, like NixOS's own
            # `checkRuleset`). Validates BOTH the port-scoped default and the
            # `computeTrustBridges` bare-protocol path, AND proves the check has teeth by
            # requiring that a bare-`tcp` ruleset is REJECTED.
            compute-firewall-nft-ruleset =
              let
                rulesOf =
                  args:
                  (inputs.nixpkgs.lib.nixosSystem {
                    system = "x86_64-linux";
                    modules = [
                      inputs.self.nixosModules.default
                      {
                        nixpkgs.hostPlatform = "x86_64-linux";
                        networking.nftables.enable = true;
                        services.boatramp = {
                          enable = true;
                          compute = true;
                          configFile = pkgs.writeText "boatramp.cfg" ''(serve: (addr: "127.0.0.1:8080"))'';
                        }
                        // args;
                      }
                    ];
                  }).config.networking.firewall.extraInputRules;
                # The module's real output for the two live paths.
                scopedRules = rulesOf {
                  computeShimUrls = {
                    sql = "http://172.17.0.1:8083";
                    kv = "http://0.0.0.0:8084";
                  };
                };
                trustRules = rulesOf { computeTrustBridges = true; };
                wrap = rules: ''
                  table inet boatramp_test {
                    chain input {
                      type filter hook input priority 0; policy drop;
                      ${rules}
                    }
                  }
                '';
                # The pre-fix bug: a bare `tcp` match (no header field) — must be REJECTED.
                badRuleset = ''
                  table inet boatramp_test {
                    chain input {
                      type filter hook input priority 0; policy drop;
                      iifname "boatramp-*" tcp accept
                    }
                  }
                '';
              in
              pkgs.runCommand "boatramp-compute-firewall-nft-ruleset"
                {
                  nativeBuildInputs = [
                    pkgs.nftables
                    pkgs.util-linux
                  ];
                  scoped = wrap scopedRules;
                  trust = wrap trustRules;
                  bad = badRuleset;
                }
                ''
                  set -eu
                  # Check in a throwaway user+net namespace, exactly as NixOS's checkRuleset does,
                  # so `nft --check` can validate against a real (empty) kernel ruleset in the sandbox.
                  check() { unshare --user --map-root-user --net ${pkgs.nftables}/bin/nft --check --file "$1"; }
                  printf '%s' "$scoped" > scoped.nft
                  printf '%s' "$trust" > trust.nft
                  printf '%s' "$bad" > bad.nft
                  echo "== realize + check the port-scoped default ruleset =="
                  cat scoped.nft
                  check scoped.nft
                  echo "== realize + check the computeTrustBridges ruleset =="
                  cat trust.nft
                  check trust.nft
                  echo "== a bare-\`tcp\` ruleset MUST be rejected (the check has teeth) =="
                  if check bad.nft 2>/dev/null; then
                    echo "FAIL: nft --check accepted a bare \`tcp\` match — the check cannot catch the M1 regression" >&2
                    exit 1
                  fi
                  echo "compute firewall nft ruleset realized + validated" > $out
                '';

            # Through `mkBoatrampVmTest` like every VM gate (stress-tolerant guest, heartbeat,
            # qemu-exit postmortem). Its defaults ARE this check's node: the service module,
            # `enable`d, the flake-built binary, and the minimal `127.0.0.1:8080` config.
            nixos-service = vmtest.mkBoatrampVmTest {
              name = "boatramp-service";
              kind = "gate";
              # A binding shim URL turns the database relay unit on (`dbRelay` is on by default);
              # a local Postgres stands in for a shared managed server behind it.
              services =
                { pkgs, lib, ... }:
                {
                  services.boatramp.computeShimUrls.kv = "http://127.0.0.1:8084";
                  services.postgresql = {
                    enable = true;
                    ensureDatabases = [ "app_acme" ];
                    ensureUsers = [
                      {
                        name = "acme_rt";
                        ensureClauses.login = true;
                      }
                    ];
                    authentication = lib.mkForce ''
                      local all all trust
                      host  all all 127.0.0.1/32 trust
                    '';
                  };
                  environment.systemPackages = [
                    pkgs.python3
                    pkgs.postgresql
                    pkgs.util-linux
                  ];
                  # Pushes a policy (one tenant, `acme`, reaching that Postgres on relay port
                  # 15440 from 127.0.0.1) over the relay's control socket, as whoever runs it.
                  environment.etc."boatramp-relay-push.py".text = ''
                    import json, socket, sys
                    policy = {
                        "generation": 1, "lease_secs": 600, "isolation_in_force": True,
                        "isolation_lease_secs": 0, "reserve_ports": [],
                        "listeners": [{"device": None, "addr": "127.0.0.1"}],
                        "servers": {"15440": {"name": "pg", "engine": "postgres",
                            "upstream": ["127.0.0.1:5432"],
                            "tenants": {"acme": {"databases": ["app_acme"], "users": ["acme_rt"]}}}},
                        "guests": [{"ip": "127.0.0.1", "device": None, "project": "acme",
                            "workload": "web", "replica": 0}],
                        "sockets": [], "max_sessions_per_tenant": 0,
                    }
                    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    s.connect("/run/boatramp-db-relay/control.sock")
                    s.sendall(json.dumps({"push": {"policy": policy, "held": []}}).encode() + b"\n")
                    answer = b""
                    while not answer.endswith(b"\n"):
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        answer += chunk
                    reply = json.loads(answer)
                    print(json.dumps({"pid": reply["pid"], "error": reply["error"], "unbound": reply["unbound"]}))
                    sys.exit(1 if reply["error"] else 0)
                  '';
                };
              # The hardened unit must reach `active` and bind its port under the full
              # ProtectSystem/Restrict* sandbox — that's the whole point. The database relay runs
              # as its own `boatramp-relay` user (not the server's), its control socket reachable
              # by the server's user through the relay's group only, and it serves a tenant.
              testScript = ''
                machine.wait_for_unit("boatramp-db-relay.service")
                machine.wait_for_unit("boatramp.service")
                machine.wait_for_open_port(8080)
                machine.wait_for_unit("postgresql.service")

                def uid_of(unit):
                    pid = machine.succeed(f"systemctl show -p MainPID --value {unit}").strip()
                    return int(machine.succeed(f"stat -c %u /proc/{pid}").strip()), pid

                relay_uid, relay_pid = uid_of("boatramp-db-relay.service")
                node_uid, _ = uid_of("boatramp.service")
                want = int(machine.succeed("id -u boatramp-relay").strip())
                assert relay_uid == want, f"the relay runs as boatramp-relay ({want}), not {relay_uid}"
                assert relay_uid not in (0, 65534, node_uid), f"relay uid {relay_uid}, node uid {node_uid}"

                # The control socket: the relay's, its group's (0660), in a 0750 directory.
                mode = machine.succeed("stat -c '%a %U %G' /run/boatramp-db-relay/control.sock").strip()
                assert mode == "660 boatramp-relay boatramp-relay", mode
                rd = machine.succeed("stat -c '%a %U %G' /run/boatramp-db-relay").strip()
                assert rd == "750 boatramp-relay boatramp-relay", rd
                # The server's unit carries the relay's group.
                assert "boatramp-relay" in machine.succeed("systemctl show -p SupplementaryGroups --value boatramp.service")

                # The relay sees no part of the data directory but the projects' socket root.
                seen = machine.succeed(f"nsenter -t {relay_pid} -m ls -A /var/lib/boatramp").split()
                assert seen == ["compute"], seen
                seen = machine.succeed(f"nsenter -t {relay_pid} -m ls -A /var/lib/boatramp/compute").split()
                assert seen == ["dbsock"], seen
                root = machine.succeed("stat -c '%a %U %G' /var/lib/boatramp/compute/dbsock").strip()
                assert root == "2711 boatramp boatramp-relay", root

                # Without the relay's group, the server's user cannot reach the control socket; a
                # stranger cannot either.
                machine.fail("setpriv --reuid=boatramp --regid=boatramp --clear-groups python3 /etc/boatramp-relay-push.py")
                machine.fail("setpriv --reuid=nobody --regid=nogroup --clear-groups python3 /etc/boatramp-relay-push.py")
                # With it (as the server's unit has it), it pushes a policy, and the relay serves the
                # tenant: acme's login reaches its database through the relay port.
                machine.succeed("systemctl stop boatramp.service")
                out = machine.succeed("setpriv --reuid=boatramp --regid=boatramp --groups=boatramp-relay python3 /etc/boatramp-relay-push.py")
                print(out)
                machine.wait_for_open_port(15440)
                got = machine.succeed("psql 'host=127.0.0.1 port=15440 user=acme_rt dbname=app_acme sslmode=disable' -tAc 'SELECT current_user'").strip()
                assert got == "acme_rt", got
                # A login that is not acme's own is refused at the relay.
                machine.fail("psql 'host=127.0.0.1 port=15440 user=postgres dbname=postgres sslmode=disable' -tAc 'SELECT 1'")
              '';
            };

            # #2 (/media pool warm-floor) — the first `mkBoatrampVmTest` instance.
            # A `cores = 2` NixOS VM + a real postgres node (TLS), running the
            # drain->burst pattern and RECORDING per-request latency for
            # `min_connections = 0` vs a warm floor. kind = "bench": records to $out,
            # never asserts a latency threshold.
            #
            # #2's warm-floor fix is accepted on its own merits (mechanism-verified);
            # this is a reproducible in-repo regression/bench HARNESS, not a gate on
            # #2 and not a steal certification.
            #
            # SCOPE (honest): this drives the pool-level driver (the real sqlx 0.8.6
            # pool, a replica of `build_pool`) INSIDE the constrained 2-core VM
            # against a real pg node — a real, reproducible, constrained-VM run. The
            # full HTTP storefront serve path (a wasm guest doing the SQL) is deferred
            # (needs a deployed component fixture). A 2-core QEMU guest approximates a
            # small box but does NOT reproduce cloud hypervisor CPU-steal (not
            # attempted here); it demonstrates the mechanism + direction, not a prod
            # number.
            media-latency = vmtest.mkBoatrampVmTest {
              name = "boatramp-media-latency";
              kind = "bench";
              cores = 2;
              # The measured path is the SQL pool (the pool-level driver), not the
              # boatramp HTTP serve path, so the boatramp service is left OFF here —
              # that keeps the full boatramp binary out of the VM closure (lean,
              # fast build). The helper still defaults the service ON for gate
              # instances that DO exercise it (e.g. a future full-serve-path test).
              services = {
                services.boatramp.enable = false;
                environment.systemPackages = [ mediaLatencyDriver ];
              };
              extraNodes.pg =
                { lib, ... }:
                {
                  services.postgresql = {
                    enable = true;
                    enableTCPIP = true;
                    ensureDatabases = [ "bench" ];
                    ensureUsers = [
                      {
                        name = "bench";
                        ensureClauses.login = true;
                      }
                    ];
                    # Trust auth over the VM subnet — the bench measures pool
                    # connection establishment, not authn; no password needed.
                    authentication = lib.mkForce ''
                      local all all trust
                      host  all all 0.0.0.0/0 trust
                      host  all all ::/0      trust
                    '';
                    settings = {
                      ssl = "on";
                      ssl_cert_file = "/var/lib/postgresql/server.crt";
                      ssl_key_file = "/var/lib/postgresql/server.key";
                      max_connections = 200;
                    };
                  };
                  # Install the self-signed cert as a root oneshot ordered BEFORE
                  # postgres (not via the module's own preStart, which we must not
                  # clobber). Postgres refuses a world-readable key, so copy it 0600.
                  systemd.services.pg-tls-cert = {
                    wantedBy = [ "multi-user.target" ];
                    before = [ "postgresql.service" ];
                    serviceConfig = {
                      Type = "oneshot";
                      RemainAfterExit = true;
                    };
                    script = ''
                      install -D -m 0600 -o postgres -g postgres \
                        ${mediaLatencyPgCert}/server.key /var/lib/postgresql/server.key
                      install -D -m 0644 -o postgres -g postgres \
                        ${mediaLatencyPgCert}/server.crt /var/lib/postgresql/server.crt
                    '';
                  };
                  networking.firewall.allowedTCPPorts = [ 5432 ];
                };
              testScript = ''
                import os

                start_all()
                pg.wait_for_unit("postgresql.service")
                pg.wait_for_open_port(5432)
                machine.wait_for_unit("multi-user.target")

                # Fail fast if the real pool driver can't reach the real pg at all
                # (guards against a vacuous green). This asserts the driver RAN, not
                # any latency threshold — appropriate for a bench.
                tls_url = "postgres://bench@pg:5432/bench?sslmode=require"
                plain_url = "postgres://bench@pg:5432/bench?sslmode=disable"

                env = "MAX=8 BURST=48 IDLE_MS=1500 DRAIN_MS=3000 TRIALS=3"
                tls = machine.succeed(f"DATABASE_URL='{tls_url}' {env} media-latency-driver")
                print(tls)
                plain = machine.succeed(f"DATABASE_URL='{plain_url}' {env} media-latency-driver")
                print(plain)

                os.makedirs(os.environ["out"], exist_ok=True)
                with open(os.path.join(os.environ["out"], "media-latency.txt"), "w") as f:
                    f.write("# boatramp #2 /media pool warm-floor bench (min=0 vs warm floor)\n")
                    f.write("# 2-core NixOS VM + real postgres node; pool-level driver\n")
                    f.write("# (real sqlx 0.8.6 pool, replica of build_pool).\n")
                    f.write("# A reproducible in-repo bench harness (NOT a gate; #2's fix\n")
                    f.write("# is accepted on its merits). QEMU 2-core approximates a small\n")
                    f.write("# box, NOT cloud hypervisor CPU-steal (not attempted): it shows\n")
                    f.write("# the mechanism + direction, not a prod number.\n\n")
                    f.write("===== TLS (sslmode=require) =====\n")
                    f.write(tls)
                    f.write("\n===== non-TLS (sslmode=disable) =====\n")
                    f.write(plain)
              '';
            };

            # #3 (overlay tunneler R2) — the REAL-kernel TUN gate. A NixOS VM with a real
            # `/dev/net/tun` and a real `systemd-resolved`, running the privileged TUN test
            # binary as root: device open + route install + the embedded-DNS round-trip
            # (the netns job's exact test), PLUS the split-DNS path the netns job can't do
            # (it runs `skip_resolver = true`) — a real `resolvectl` per-link, zone-scoped
            # override, proven by a lookup THROUGH systemd-resolved returning a synthetic IP
            # that a real TCP connection then drives an overlay dial through. kind = "gate":
            # the testScript ASSERTS (a regression fails the check), and it supersedes
            # `tunnel.yml`'s bespoke privileged-netns job (plan decision 3).
            tunnel-tun = vmtest.mkBoatrampVmTest {
              name = "boatramp-tunnel-tun";
              kind = "gate";
              services = {
                # Only the VM + its kernel/resolver are needed — not the boatramp service
                # (keeps the full server binary out of this VM's closure).
                services.boatramp.enable = false;
                # The split-DNS half needs a real resolver to apply the `resolvectl`
                # per-link override against (plan §3.6 preferred path). Disable mDNS +
                # LLMNR: systemd-resolved's mDNS responder otherwise binds UDP :5353,
                # which is exactly the loopback port the embedded DNS responder uses —
                # leaving it on makes every bind fail `AddrInUse`.
                services.resolved = {
                  enable = true;
                  # No upstream/fallback DNS in a hermetic VM — so resolved answers the in-zone
                  # name straight from the TUN link's responder and never stalls on unreachable
                  # fallback servers (8.8.8.8/1.1.1.1/…) for anything it can't resolve locally.
                  fallbackDns = [ ];
                  settings.Resolve = {
                    MulticastDNS = "no";
                    LLMNR = "no";
                  };
                };
                # Guarantee the TUN kernel module + its /dev/net/tun node are present.
                boot.kernelModules = [ "tun" ];
                # The real TCP round-trip through the TUN relies on the kernel delivering the
                # netstack's SYN-ACK (src = a synthetic CIDR address) back to the connecting
                # socket. Turn OFF reverse-path filtering (a synthetic src on the TUN link can
                # otherwise be dropped as a martian) and the firewall (its INPUT policy must not
                # drop traffic arriving on the TUN), and allow forwarding — the production
                # posture is an operator's box, not this hardened test VM's defaults.
                boot.kernel.sysctl = {
                  "net.ipv4.conf.all.rp_filter" = 0;
                  "net.ipv4.conf.default.rp_filter" = 0;
                  "net.ipv4.ip_forward" = 1;
                };
                networking.firewall.enable = false;
                environment.systemPackages = [
                  overlayTunnelTunTestBin
                  pkgs.iproute2
                ];
              };
              testScript = ''
                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("systemd-resolved.service")
                # The real kernel TUN device node — the whole point of a VM over the fast gate.
                machine.succeed("test -c /dev/net/tun")
                # The embedded DNS responder needs loopback :5353 free — assert nothing (e.g.
                # resolved's mDNS) is holding it, so a bind failure can't masquerade as a logic bug.
                machine.succeed("! ss -H -lun 'sport = :5353' | grep -q .")

                # Run BOTH #[ignore]d privileged tests as root against the VM's real kernel +
                # resolver. --test-threads=1 so the two tests' TUN devices / routes / DNS
                # responders (both bind 127.0.0.1:5353) never overlap.
                out = machine.succeed(
                    "tun_privileged --ignored --test-threads=1 --nocapture 2>&1"
                )
                print(out)

                # Guard against a vacuous green (0 tests run, or one silently filtered out):
                # BOTH named tests must actually have run and the suite must report 2 passed.
                assert (
                    "a_real_tcp_connection_through_the_kernel_tun_device_drives_a_dial_attempt" in out
                ), "the device/route/embedded-DNS test did not run"
                assert (
                    "split_dns_via_the_host_resolver_scopes_only_the_zone_and_a_lookup_drives_a_dial" in out
                ), "the split-DNS (resolvectl) test did not run"
                assert "test result: ok. 2 passed" in out, "both privileged TUN tests must pass"
              '';
            };

            # #7 (project export/import) — the LIVE round-trip GATE, as a declarative
            # nixosTest institutionalizing the nightly "project export/import live — Postgres
            # pgvector + MySQL" host-runner job. A single VM runs its own docker daemon (fed
            # offline from the nix store — the hermetic test sandbox has no registry access)
            # with the pgvector + mysql server containers AND the ephemeral pg_dump /
            # pg_restore / mysqldump CLIENT containers the real `NodeProjectExport` driver
            # launches via `run_ephemeral`, then runs the REAL test binary and greps for every
            # one of its success markers (a self-skip would still print `ok`, so the markers
            # are the gate). kind = "gate".
            export-import-live = vmtest.mkBoatrampVmTest {
              name = "boatramp-export-import-live";
              kind = "gate";
              # The serial suite takes ~64 min on a typical pool runner and ~95 min under heavy
              # steal (2.5x the steal ticks: a 2026-12-26 run was killed at the old 90-min suite cap
              # with 42 of 43 tests done, while the nightly passed the same commit). Give the whole
              # test 4 h so steal stretches it, never fails it (the job allows 5 h, the build
              # takes ~45 min).
              globalTimeout = 14400;
              # Two vCPUs: on one, the guest's own load (dockerd, two DB servers, a stream of
              # ephemeral client containers, the test binary) serialized behind the host's steal
              # — starting one client container took 27 s in a failed pool run.
              cores = 2;
              # A docker-in-VM run of two DB servers + several ephemeral client containers +
              # the loaded image closure needs headroom over the default guest disk/RAM.
              memoryMB = 6144;
              services = {
                services.boatramp.enable = false;
                # Docker + a SYSTEMD-managed containerd (event-driven readiness, no dockerd
                # 15s managed-containerd timer) — tolerates a loaded nested first boot.
                imports = [ vmtest.dockerDaemonModule ];
                # An offline Docker-Hub mirror: a native registry (no image needed) that the
                # daemon consults FIRST for every docker.io pull — so the driver's
                # `run_ephemeral` pull of `pgvector/pgvector:pg16` / `mysql:8.0` / `postgres:16`
                # resolves against local blobs, never the (unreachable) internet.
                services.dockerRegistry = {
                  enable = true;
                  listenAddress = "127.0.0.1";
                  port = 5000;
                };
                virtualisation.docker.daemon.settings = {
                  registry-mirrors = [ "http://127.0.0.1:5000" ];
                };
                # Bigger guest disk for the loaded image layers + the dump/restore temp files.
                virtualisation.diskSize = 12000;
                environment.systemPackages = [
                  projectExportTestBin
                  projectSyncXnodeTestBin
                  construensSelfhealTestBin
                  construensAtomicSwapTestBin
                  pkgs.skopeo
                ];
                # Seed the mirror from the nix-store image tarballs BEFORE the test runs. Each
                # is copied under the SAME docker.io repo path the daemon will ask the mirror
                # for (official images under `library/`).
                systemd.services.seed-registry = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "docker-registry.service" ];
                  requires = [ "docker-registry.service" ];
                  path = [ pkgs.skopeo ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                  };
                  script = ''
                    set -euo pipefail
                    # `--insecure-policy`: this minimal VM ships no containers trust
                    # policy.json; accept any image signature policy for the copy (the
                    # images are pinned-by-digest nix-store fixed-output derivations, not fetched at runtime).
                    copy() {
                      skopeo --insecure-policy copy --dest-tls-verify=false --retry-times 3 \
                        "docker-archive:$1" "docker://127.0.0.1:5000/$2"
                    }
                    copy ${exportImportImages.pgvector}    pgvector/pgvector:pg16
                    copy ${exportImportImages.postgres}    library/postgres:16
                    copy ${exportImportImages.mysql}       library/mysql:8.0
                    copy ${exportImportImages.mysqlDebian} library/mysql:8.0-debian
                  '';
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("docker.service")
                machine.wait_for_unit("docker-registry.service")
                machine.wait_for_unit("seed-registry.service")

                # Stand the two DB servers up exactly as the host-runner job does — on the
                # docker default bridge, so both the test process AND the ephemeral client
                # containers it launches (siblings on that bridge) reach them by container IP.
                # `-c wal_level=logical …` enables logical decoding so the pg WAL true-delta gate
                # can create a pgoutput capture slot (a bring-your-own test pg must be launched
                # with it, as `managed_db_spec` bakes it into a managed DB's launch argv).
                machine.succeed(
                    "docker run -d --name brexport-pg -e POSTGRES_PASSWORD=postgres "
                    "pgvector/pgvector:pg16 "
                    "-c wal_level=logical -c max_replication_slots=10 -c max_wal_senders=10"
                )
                # `--log-bin --binlog-format=ROW --gtid-mode=ON …` enables the row binlog + GTID so
                # the mysql binlog TRUE-DELTA gate can snapshot-pin a base + stream the delta;
                # `--log-bin-trust-function-creators=ON` lets the non-SUPER shadow-apply user CREATE
                # TRIGGER/FUNCTION on a binlog-on server (the routines/triggers/views gate) — else
                # ERROR 1419. Mirrors `managed_db_spec` (the way a managed DB's launch argv bakes them).
                machine.succeed(
                    "docker run -d --name brexport-mysql -e MYSQL_ROOT_PASSWORD=mysql "
                    "mysql:8.0 --default-authentication-plugin=mysql_native_password "
                    "--log-bin --binlog-format=ROW --gtid-mode=ON "
                    "--enforce-gtid-consistency=ON --log-bin-trust-function-creators=ON --server-id=1"
                )

                # Wait for both to accept connections (readiness, not a fixed sleep).
                machine.wait_until_succeeds(
                    "docker exec brexport-pg pg_isready -U postgres", timeout=120
                )
                machine.wait_until_succeeds(
                    "docker exec brexport-mysql mysqladmin ping -h 127.0.0.1 -uroot -pmysql",
                    timeout=300,
                )

                pg_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' brexport-pg"
                ).strip()
                my_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' brexport-mysql"
                ).strip()
                print(f"pg={pg_ip} mysql={my_ip}")

                env = (
                    f"BOATRAMP_TEST_PG_URL=postgres://postgres:postgres@{pg_ip}:5432/postgres "
                    f"BOATRAMP_TEST_MYSQL_URL=mysql://root:mysql@{my_ip}:3306/mysql"
                )
                out = machine.succeed(
                    # The serial (`--test-threads=1`, shared pg+mysql) live suite runs 43 heavy
                    # provision/dump/restore gates — ~64 min on a typical pool runner, ~95 min under
                    # heavy steal (the 5400 s cap killed one such run one test short). 3 h is
                    # generous headroom under contention; failures are the tests' own, never the
                    # clock's. (Follow-up: split this suite across VM-gate legs if it keeps growing.)
                    f"{env} project_export_roundtrip --nocapture --test-threads=1 2>&1",
                    timeout=10800,
                )
                print(out)

                # HARD gate: every live/always-on test must actually run (both DBs reachable,
                # docker usable for the ephemeral client containers) — a self-skip still prints
                # `ok`, so require the exact passed count AND every success marker, exactly like
                # the host-runner job's grep gate.
                # 43 = the 41 `project-export` tests + the 2 `sql-delta-libsql` libsql true-delta gates.
                assert re.search(r"test result: ok\. 43 passed", out), "not all 43 tests ran (silent skip?)"
                for marker in [
                    "PROJECT EXPORT ROUNDTRIP OK",
                    "PROJECT EXPORT PG CHUNKED SHADOW OK",
                    "PROJECT EXPORT PG CORRUPTION ABORT OK",
                    "PROJECT EXPORT PG CRAFTED ESCAPE REFUSED OK",
                    "PROJECT EXPORT PG CRAFTED ESCAPE DRIVER OK",
                    "PROJECT EXPORT PG PGVECTOR ROUNDTRIP OK",
                    "PROJECT EXPORT DRIVER ROUNDTRIP OK",
                    "PROJECT EXPORT PG TRUE-DELTA OK",
                    "PROJECT EXPORT PG OVERLAP-WINDOW OK",
                    "PROJECT EXPORT PG TRUE-DELTA CHAIN OK",
                    "PROJECT EXPORT MYSQL ROUNDTRIP OK",
                    "PROJECT EXPORT MYSQL SHADOW OK",
                    "PROJECT EXPORT MYSQL TRUE-DELTA OK",
                    "PROJECT EXPORT MYSQL TRUE-DELTA CHAIN OK",
                    "PROJECT EXPORT LIBSQL ROUNDTRIP OK",
                    "PROJECT EXPORT LIBSQL CHUNKED ATOMIC OK",
                    "PROJECT EXPORT LIBSQL TRUE-DELTA OK",
                    "PROJECT EXPORT LIBSQL TRUE-DELTA CHAIN OK",
                    "PROJECT EXPORT CLONE SELF-PROVISION SHARED TENANT OK",
                    "PROJECT EXPORT CROSS-TENANT LEAK GATE OK",
                    "PROJECT SYNC MANAGED PG SHADOW LAND OK",
                    "PROJECT SYNC MANAGED MYSQL SHARED SHADOW LAND OK",
                    "PROJECT SYNC SHARED RLS FORCE REPLICATE OK",
                    "PROJECT SYNC IDEMPOTENCY ORPHAN OK",
                    "PROJECT SYNC UNDECLARED ORPHAN RECONCILE OK",
                    "PROJECT SYNC ORPHAN DROP OWNING-ROLES OK",
                    "PROJECT SYNC COLLIDING ORPHAN RECONCILE ROLES OK",
                    "PROJECT SYNC SELF-HEAL TANGLE OK",
                    "PROJECT SYNC SELF-HEAL RESTORE-FAILURE RECOVERABLE OK",
                    "PROJECT SYNC SELF-HEAL ABSENT-PRIMARY RECOVERABLE OK",
                    "PROJECT SYNC SELF-HEAL DROP-SOFT-DELETED KEEPS ORPHAN OK",
                    "PROJECT SYNC STARTUP SWEEP PRESERVES POPULATED OLD OK",
                    "PROJECT SYNC SELF-HEAL TOMBSTONE REAPED+RECOVERED OK",
                    "PROJECT SYNC SELF-HEAL TOMBSTONE CONFIGURED GRACE OK",
                    "PROJECT SYNC SELF-HEAL RECOVER OCCUPIED CLEAR OK",
                    "PROJECT SYNC BOOT-PRESERVED OLD TRACKED NEXT SYNC OK",
                    "PROJECT SYNC TENANCY MISMATCH FAIL-CLOSED OK",
                    "PROJECT SYNC DELTA TENANCY MISMATCH FAIL-CLOSED OK",
                    "PROJECT SYNC MYSQL DELTA TENANCY MISMATCH REFUSED OK",
                    "PROJECT EXPORT MYSQL ROUTINES+TRIGGERS OK",
                    "PROJECT EXPORT MYSQL VIEW-NAME INJECTION REFUSED OK",
                ]:
                    assert marker in out, f"missing success marker: {marker}"

                # v0.59.2 cross-node SOURCE-VERSION-INDEPENDENCE gate — the REAL clone/stream +
                # project-import handlers on a SOURCE + TARGET node (self-skips → gate on markers).
                xnode = machine.succeed(
                    f"{env} project_sync_cross_node_source_independent_live "
                    f"--nocapture --test-threads=1 2>&1",
                    timeout=1200,
                )
                print(xnode)
                assert re.search(r"test result: ok\. 2 passed", xnode), (
                    "both cross-node source-independent tests must run (silent skip?)"
                )
                for marker in [
                    "PROJECT SYNC CROSS-NODE PG SOURCE-INDEPENDENT OK",
                    "PROJECT SYNC CROSS-NODE MYSQL SOURCE-INDEPENDENT OK",
                ]:
                    assert marker in xnode, f"missing success marker: {marker}"

                # The construens self-heal gates (same servers; self-skip → gate on count + markers).
                selfheal = machine.succeed(
                    f"{env} construens_selfheal_empty_mirror_live --nocapture --test-threads=1 2>&1",
                    timeout=1200,
                )
                print(selfheal)
                assert re.search(r"test result: ok\. 1 passed", selfheal), (
                    "the construens self-heal preserve-live test must run (silent skip?)"
                )
                assert "CONSTRUENS SELFHEAL PRESERVES LIVE OK" in selfheal, (
                    "missing success marker: CONSTRUENS SELFHEAL PRESERVES LIVE OK"
                )
                swap = machine.succeed(
                    f"{env} construens_atomic_swap_live --nocapture --test-threads=1 2>&1",
                    timeout=1200,
                )
                print(swap)
                assert re.search(r"test result: ok\. 2 passed", swap), (
                    "both construens atomic-swap tests must run (silent skip?)"
                )
                for marker in [
                    "CONSTRUENS EXISTING-DEST HEAL LANDS OK",
                    "CONSTRUENS RESTORE-FAIL LIVE INTACT OK",
                ]:
                    assert marker in swap, f"missing success marker: {marker}"

                machine.succeed("docker rm -f brexport-pg brexport-mysql || true")
              '';
            };

            # The managed-database ROOT gates as a merge gate (owner decision 2026-12-22: off the
            # manually-disabled capability workflow, onto the pool): cross-tenant isolation with the
            # adoption / incarnation / stale guards, the rls_session guard on Postgres AND MySQL,
            # Single-mode volume isolation and reconcile stability. They need root + the NATIVE
            # container backend (userns, veth into a bridge, cgroup-v2) — the VM is root, so no host
            # sudo. The backend pulls images over its own HTTPS client and the sandbox has no
            # network, so the pinned image tarballs are unpacked once at boot (`umoci`, as root, so
            # ownership is the image's) and the tests pre-stage them into the backend's image cache
            # exactly as a completed pull leaves it (`tests/support/offline_images.rs`). kind = "gate":
            # exact passed counts + every success marker (a self-skip prints `ok` too). Also runs
            # the backend's own `container_live` seam (run_ephemeral, co-located pgvector, managed-DB
            # volume isolation) and the veth + tap per-port anti-spoof gates — moved here from the
            # disabled capability workflow.
            native-container-live = vmtest.mkBoatrampVmTest {
              name = "boatramp-native-container-live";
              kind = "gate";
              # Seven serial node gates (30 min each under load) + the six-test container_live
              # battery (60 min): generous hang guards, never a pass/fail bar.
              globalTimeout = 18000;
              cores = 2;
              memoryMB = 6144;
              services = {
                services.boatramp.enable = false;
                # The gates' own bridge + the container traffic on it; nothing else listens.
                networking.firewall.enable = false;
                # /dev/net/tun for the tap anti-spoof gate; br_netfilter for the isolation gate,
                # which runs with bridged frames in the IP hooks and its hairpin step in both
                # modes (it fails if it cannot). Off by default here, so the other gates keep
                # bridged frames out of the IP hooks; the isolation gate switches and restores it.
                boot.kernelModules = [
                  "tun"
                  "br_netfilter"
                ];
                boot.kernel.sysctl = {
                  "net.bridge.bridge-nf-call-iptables" = 0;
                  "net.bridge.bridge-nf-call-ip6tables" = 0;
                  "net.bridge.bridge-nf-call-arptables" = 0;
                };
                virtualisation.diskSize = 16000;
                environment.systemPackages = nativeContainerTestBins ++ [
                  containerLiveTestBin
                  vethAntispoofTestBin
                  tapAntispoofTestBin
                  pkgs.postgresql
                  pkgs.iproute2
                  pkgs.nftables
                  pkgs.iptables
                  # A released guest address's conntrack entries are forgotten (`conntrack -D`),
                  # as on a production node (the NixOS module puts it on the service's path).
                  pkgs.conntrack-tools
                  # `modprobe br_netfilter` / `modprobe -r` for the isolation gate's hairpin step.
                  pkgs.kmod
                  # The isolation gate probes from inside each container's network namespace.
                  pkgs.util-linux
                  pkgs.iputils
                  # The relay gate's host-side `psql`, run inside a guest's network namespace.
                  pkgs.postgresql_16
                ];
                # Unpack each image the gates launch from its pinned nix-store tarball into
                # /var/lib/offline-images/<name>/{ref,rootfs,config.json} (see the test support
                # module for the layout).
                systemd.services.unpack-offline-images = {
                  wantedBy = [ "multi-user.target" ];
                  path = [
                    pkgs.skopeo
                    pkgs.umoci
                    pkgs.jq
                  ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                    TimeoutStartSec = "30min";
                  };
                  script = ''
                    set -euo pipefail
                    out=/var/lib/offline-images
                    layout=/var/lib/offline-oci
                    rm -rf "$out" "$layout"
                    mkdir -p "$out"
                    unpack() {
                      name="$1" tar="$2" ref="$3"
                      skopeo --insecure-policy copy "docker-archive:$tar" "oci:$layout:$name"
                      mkdir -p "$out/$name"
                      umoci raw unpack --image "$layout:$name" "$out/$name/rootfs"
                      printf '%s\n' "$ref" > "$out/$name/ref"
                      skopeo inspect --config "docker-archive:$tar" | jq '{
                        entrypoint: (.config.Entrypoint // []),
                        cmd: (.config.Cmd // []),
                        env: (.config.Env // []),
                        workdir: (.config.WorkingDir // "")
                      }' > "$out/$name/config.json"
                    }
                    unpack pgvector ${exportImportImages.pgvector} pgvector/pgvector:pg16
                    unpack mysql ${exportImportImages.mysql} mysql:8.0
                    # container_live's run_ephemeral client image (CONTAINER_EPHEMERAL_IMAGE).
                    unpack alpine ${exportImportImages.alpine} alpine:3.20
                    rm -rf "$layout"
                  '';
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("unpack-offline-images.service", timeout=1800)

                # The bridge + gateway the gates expect, and a delegated cgroup-v2 subtree with
                # the controllers the backend writes limits for.
                machine.succeed(
                    "ip link add br-boatramp type bridge && "
                    "ip addr add 10.0.0.1/24 dev br-boatramp && "
                    "ip link set br-boatramp up && "
                    "echo '+cpu +memory +pids' > /sys/fs/cgroup/cgroup.subtree_control && "
                    "mkdir -p /sys/fs/cgroup/boatramp && "
                    "echo '+cpu +memory +pids' > /sys/fs/cgroup/boatramp/cgroup.subtree_control"
                )

                env = (
                    "BOATRAMP_BIN=${self'.packages.default}/bin/boatramp "
                    "BOATRAMP_TEST_OFFLINE_IMAGES=/var/lib/offline-images "
                    "RUST_BACKTRACE=1"
                )
                # (binary, extra args, exact passed count, success markers, timeout seconds)
                gates = [
                    # Per-port L2/L3 anti-spoof on the shared bridge (veth = native container
                    # backend, tap = VMM backend; the SAME production ruleset).
                    ("veth_antispoof_live", "", 1, ["VETH-ANTISPOOF-LIVE-OK:"], 900),
                    ("antispoof_live", "", 1, ["ANTISPOOF-LIVE-OK:"], 900),
                    ("tenant_isolation_live", "", 1, [
                        "TENANT ISOLATION OK: acme reaches acme, acme denied globex",
                        "ADOPTION GUARD OK: a re-created project is refused the previous owner",
                        "INCARNATION GUARD OK: soft-delete re-create, DSN mint and planted credential all refused",
                        "STALE INCARNATION OK: a name re-created by a 0.77 node is refused and resolved without adoption",
                    ], 1800),
                    ("rls_session_live", "", 1, ["RLS SESSION GUARD OK"], 1800),
                    ("rls_session_mysql_live", "", 1, ["RLS SESSION GUARD OK (mysql)"], 1800),
                    ("single_volume_live", "", 1, ["SINGLE VOLUME ISOLATION OK"], 1800),
                    ("single_reconcile_live", "", 1, ["SINGLE RECONCILE OK:", "SINGLE REPROVISION OK:"], 1800),
                    ("native_project_isolation_live", "", 1, [
                        "HAIRPIN-BOTH-MODES-OK:",
                        "NATIVE PROJECT ISOLATION OK:",
                        "NATIVE SHARED SERVER + ONE-SHOT ISOLATION OK:",
                    ], 1800),
                    # The backend's own live seam: run_ephemeral (the export/import engine), the
                    # co-located pgvector in both id-mapping modes, and the co-located managed-DB
                    # volume isolation / legacy single-claimant adoption / F4 turnkey gates.
                    ("container_live",
                     "--exact container_live_run_ephemeral "
                     "container_live_postgres_from_oci_image container_live_postgres_host_root "
                     "container_colocated_managed_dbs_get_isolated_volumes "
                     "container_legacy_data_volume_adopted_only_by_the_claimant "
                     "container_f4_node_default_pg_adopts_data_colocated_control_fresh",
                     6, [
                        "native run_ephemeral OK: streamed stdout + stdin round-trip + non-zero exit code",
                        "co-located pgvector from an OCI image (rootless):",
                        "co-located pgvector from an OCI image (host-root):",
                        "colocated isolation OK:",
                        "legacy single-claimant adoption + refuse-on-unproven OK",
                        "F4 turnkey OK:",
                    ], 3600),
                    # The host-side database relay on the native bridge.
                    ("native_db_relay_live", "", 1, ["DB RELAY NATIVE OK:"], 1800),
                    # Deleted / unclaimed replicas are retired (and an unmarked cgroup is not).
                    ("orphan_replicas_native_live", "", 1,
                     ["orphan_replicas_native_live: ALL ASSERTIONS HELD"], 1800),
                ]
                # Run EVERY gate before asserting (no fail-fast): one failing gate never hides
                # another's result.
                failures = []
                for binary, args, count, markers, budget in gates:
                    status, out = machine.execute(
                        f"{env} CONTAINER_EPHEMERAL_IMAGE=alpine:3.20 "
                        f"{binary} --ignored --test-threads=1 --nocapture {args} 2>&1",
                        timeout=budget,
                    )
                    print(f"===== {binary} (exit {status}) =====")
                    print(out)
                    if status != 0 or not re.search(rf"test result: ok\. {count} passed", out):
                        failures.append(f"{binary}: did not pass all {count} test(s) (exit {status}; silent skip?)")
                    for marker in markers:
                        if marker not in out:
                            failures.append(f"{binary}: missing success marker: {marker}")
                    # The released-address conntrack flush must actually run here.
                    if "cannot run `conntrack`" in out:
                        failures.append(f"{binary}: the `conntrack` tool was not found")
                assert not failures, "native-container live gates failed:\n" + "\n".join(failures)
              '';
            };

            # The project-sync blob-transfer robustness gate as a merge gate (it touches the
            # project export/import driver): a mid-stream 503 is ridden past, not an aborted run.
            # A real S3 store — SeaweedFS, run natively in the VM (nixpkgs, no image) — behind the
            # test's own fault-injecting proxy. Exact passed count + its success marker.
            sync-blob-robustness-live = vmtest.mkBoatrampVmTest {
              name = "boatramp-sync-blob-robustness-live";
              kind = "gate";
              memoryMB = 3072;
              services = {
                services.boatramp.enable = false;
                environment.systemPackages = [
                  syncBlobRobustnessTestBin
                  pkgs.curl
                ];
                systemd.services.seaweedfs-s3 = {
                  wantedBy = [ "multi-user.target" ];
                  serviceConfig = {
                    ExecStart = "${pkgs.seaweedfs}/bin/weed server -dir=/var/lib/seaweedfs -ip=127.0.0.1 -ip.bind=127.0.0.1 -s3 -s3.port=8333";
                    StateDirectory = "seaweedfs";
                    Restart = "on-failure";
                  };
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("seaweedfs-s3.service")
                # Readiness, not a fixed sleep: the S3 face answers once the master + volume are up.
                machine.wait_until_succeeds(
                    "test \"$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8333/)\" = 200",
                    timeout=300,
                )
                machine.succeed("curl -sf -X PUT http://127.0.0.1:8333/boatramp")
                out = machine.succeed(
                    "AWS_ACCESS_KEY_ID=anykey AWS_SECRET_ACCESS_KEY=anysecret AWS_REGION=us-east-1 "
                    "BOATRAMP_TEST_S3_ENDPOINT=http://127.0.0.1:8333 BOATRAMP_TEST_S3_BUCKET=boatramp "
                    "BOATRAMP_SYNC_GATE_BLOBS=50 BOATRAMP_SYNC_GATE_BLOB_KB=512 "
                    "sync_blob_robustness_live --ignored --nocapture 2>&1",
                    timeout=1200,
                )
                print(out)
                assert re.search(r"test result: ok\. 1 passed", out), "the gate did not run (silent skip?)"
                assert "SYNC BLOB ROBUSTNESS 503 RIDE-PAST OK" in out, "missing success marker"
              '';
            };

            # Compute-bridge sandbox-relaxation GATE. The `services.boatramp.compute =
            # true` module option must relax the systemd sandbox enough for the Linux
            # compute backends to run. The regression it guards: with a non-root `User=`
            # under `NoNewPrivileges=true`, a capability in the bounding set alone is
            # INERT (only an AMBIENT cap is effective), and `AF_NETLINK` was never
            # allowed — so the node's `ensure_bridge` rtnetlink socket failed
            # EAFNOSUPPORT ("os error 97") and EVERY container/VMM backend was disabled
            # at node init. This boots a real VM with `compute = true` + a `[compute]`
            # config section (which switches the node into compute mode so it actually
            # runs `ensure_bridge` on start — no `/dev/kvm` or docker needed to exercise
            # the bridge path) and asserts the `br-boatramp` bridge is created + addressed
            # under the relaxed sandbox, with the failure line absent from the journal.
            # kind = "gate": a regression (e.g. dropping the ambient caps or AF_NETLINK)
            # fails the check.
            compute-bridge = vmtest.mkBoatrampVmTest {
              name = "boatramp-compute-bridge";
              kind = "gate";
              services = {
                # The relaxation under test: ambient net_admin/sys_admin/setuid/setgid +
                # AF_NETLINK, gated strictly behind this option.
                services.boatramp.compute = true;
                # A `[compute]` section switches the node into compute mode, so `serve`
                # assembles the backends — and thus runs `ensure_bridge` — on start. Every
                # other compute field defaults (bridge `br-boatramp`, subnet
                # `10.0.0.0/24`, gateway `.1`), so no backend capability is required to
                # reach the bridge-creation path this gate covers.
                services.boatramp.configFile = pkgs.writeText "boatramp-compute.cfg" ''
                  (serve: (addr: "127.0.0.1:8080", data_dir: "/var/lib/boatramp/data"), compute: ())
                '';
                # `ip` for the host-side bridge assertions. The service runs without
                # PrivateNetwork, so the bridge it creates is visible in the host netns.
                environment.systemPackages = [ pkgs.iproute2 ];
              };
              testScript = ''
                machine.wait_for_unit("boatramp.service")
                # The node assembles its compute backends — running `ensure_bridge` over
                # rtnetlink — BEFORE it binds the HTTP listener, so an open :8080 proves
                # the bridge-creation attempt has already completed (whether it succeeded
                # or, on a regression, failed and disabled the backends).
                machine.wait_for_open_port(8080)

                # Regression assertion #1: the exact EAFNOSUPPORT ("os error 97") failure
                # this fix closes must be ABSENT — i.e. the backends were not disabled at
                # init for want of AF_NETLINK / an effective CAP_NET_ADMIN. `grep -q`
                # returns non-zero when the line is absent, which is the pass condition.
                machine.fail(
                    "journalctl -b -u boatramp.service --no-pager | "
                    "grep -q 'could not create the compute bridge'"
                )

                # Regression assertion #2: the bridge actually exists on the host AND
                # carries its `.1` gateway address — proving the full rtnetlink path
                # (SIOCBRADDBR create + link-up + addr-add) ran under the relaxed sandbox,
                # not merely that the process started.
                machine.succeed("ip link show br-boatramp")
                machine.succeed("ip -4 addr show dev br-boatramp | grep -qw 10.0.0.1")
              '';
            };

            # VM tranche (nix/CUTOVER-ci-pool.md "PHASE B (VM tranche)") — ci.yml
            # `test-kv-sql-backend`'s REAL Postgres + MySQL steps (the no-DB battery at the top of
            # that job needs no live service and is left for a future crane-check batch; it is not
            # gated on /dev/kvm). Docker-in-VM, same shape as `export-import-live`: an offline
            # registry mirror seeded from the already-pinned `exportImportImages` tarballs, two
            # plain `docker run` servers with the SAME creds ci.yml's `services:` containers use,
            # then the prebuilt `--lib` harness binaries run byte-faithfully against them — each
            # live battery's exact test-name list + "N passed" count + every marker, followed by
            # its anti-hollow mutation loop (each mutation MUST turn the gate RED, `machine.fail`).
            test-kv-sql-backend = vmtest.mkBoatrampVmTest {
              name = "boatramp-test-kv-sql-backend";
              kind = "gate";
              memoryMB = 4096;
              services = {
                services.boatramp.enable = false;
                # Docker + a SYSTEMD-managed containerd (event-driven readiness, no dockerd
                # 15s managed-containerd timer) — tolerates a loaded nested first boot.
                imports = [ vmtest.dockerDaemonModule ];
                services.dockerRegistry = {
                  enable = true;
                  listenAddress = "127.0.0.1";
                  port = 5000;
                };
                virtualisation.docker.daemon.settings = {
                  registry-mirrors = [ "http://127.0.0.1:5000" ];
                };
                virtualisation.diskSize = 8000;
                environment.systemPackages = [
                  kvsqlStoragePgTestBin
                  kvsqlServerPgTestBin
                  kvsqlStorageMysqlTestBin
                  pkgs.skopeo
                ];
                systemd.services.seed-registry = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "docker-registry.service" ];
                  requires = [ "docker-registry.service" ];
                  path = [ pkgs.skopeo ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                  };
                  script = ''
                    set -euo pipefail
                    copy() {
                      skopeo --insecure-policy copy --dest-tls-verify=false --retry-times 3 \
                        "docker-archive:$1" "docker://127.0.0.1:5000/$2"
                    }
                    copy ${exportImportImages.postgres} library/postgres:16
                    copy ${exportImportImages.mysql}    library/mysql:8.0
                  '';
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("docker.service")
                machine.wait_for_unit("docker-registry.service")
                machine.wait_for_unit("seed-registry.service")

                # Same creds ci.yml's postgres:16-alpine/mysql:8 service containers use —
                # the server image's TAG doesn't matter to these tests, only the engine.
                machine.succeed(
                    "docker run -d --name kvsql-pg -e POSTGRES_USER=boatramp "
                    "-e POSTGRES_PASSWORD=boatramp -e POSTGRES_DB=boatramp postgres:16"
                )
                machine.succeed(
                    "docker run -d --name kvsql-mysql -e MYSQL_USER=boatramp "
                    "-e MYSQL_PASSWORD=boatramp -e MYSQL_DATABASE=boatramp "
                    "-e MYSQL_ROOT_PASSWORD=boatramp mysql:8.0"
                )
                machine.wait_until_succeeds("docker exec kvsql-pg pg_isready -U boatramp", timeout=120)
                machine.wait_until_succeeds(
                    "docker exec kvsql-mysql mysqladmin ping -h 127.0.0.1 -uboatramp -pboatramp",
                    timeout=300,
                )

                pg_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' kvsql-pg"
                ).strip()
                my_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' kvsql-mysql"
                ).strip()
                print(f"pg={pg_ip} mysql={my_ip}")

                pg_url = f"postgres://boatramp:boatramp@{pg_ip}:5432/boatramp"
                my_url = f"mysql://boatramp:boatramp@{my_ip}:3306/boatramp"

                def check_red(mut, names, binname, env, envname):
                    cmd = (
                        f"{envname}={env} BOATRAMP_KVSQL_MUTATION={mut} "
                        f"{binname} --test-threads=1 {names}"
                    )
                    machine.fail(cmd)
                    print(f"mutation verified RED: {mut} ({binname})")

                # --- Postgres live gate battery (ci.yml "kv-sql Postgres live gate battery") ---
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} kvsql-storage-pg --nocapture --test-threads=1 "
                    "sqlkv_pg_cas_race_has_exactly_one_winner "
                    "sqlkv_pg_conformance "
                    "sqlkv_pg_declares_multi_writer "
                    "sqlkv_pg_change_log_carries_no_secret_values "
                    "crownjewel_concurrent_secret_rotation_no_lost_update "
                    "crownjewel_rotate_vs_delete_no_resurrection "
                    "crownjewel_tenant_name_cap_holds_under_concurrency "
                    "crownjewel_concurrent_policy_edit_no_lost_write "
                    "shared_election_single_leader_under_concurrency "
                    "shared_control_plane_identity_detects_commingle_and_split_brain "
                    "sqlkv_cross_backend_dump_roundtrip_sqlite_pg "
                    "sqlkv_dump_scan_reads_real_versions 2>&1"
                )
                print(out)
                assert re.search(r"test result: ok\. 12 passed", out), (
                    "kv-sql PG battery: not all 12 ran (silent skip?)"
                )
                for marker in [
                    "SQLKV PG CONFORMANCE OK [postgres]",
                    "SQLKV PG CAS RACE OK [postgres]",
                    "SQLKV PG MF-6 CUSTODY OK [postgres]",
                    "SQLKV PG CROWNJEWEL ROTATION OK [postgres]",
                    "SQLKV PG CROWNJEWEL RESURRECTION OK [postgres]",
                    "SQLKV PG CROWNJEWEL TENANT CAP OK [postgres]",
                    "SQLKV PG CROWNJEWEL POLICY EDIT OK [postgres]",
                    "SQLKV PG SHARED ELECTION OK [postgres]",
                    "SQLKV PG CP IDENTITY OK [postgres]",
                    "SQLKV CROSS-BACKEND DUMP OK [postgres]",
                ]:
                    assert marker in out, f"missing kv-sql PG marker: {marker}"

                # --- Postgres anti-hollow mutation loops (each MUST go RED) ---
                check_red(
                    "drop_cas_predicate", "sqlkv_pg_cas_race_has_exactly_one_winner",
                    "kvsql-storage-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )
                check_red(
                    "drop_crownjewel_cas",
                    "crownjewel_concurrent_secret_rotation_no_lost_update "
                    "crownjewel_rotate_vs_delete_no_resurrection "
                    "crownjewel_tenant_name_cap_holds_under_concurrency "
                    "crownjewel_concurrent_policy_edit_no_lost_write",
                    "kvsql-storage-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )
                check_red(
                    "disable_leader_lock", "shared_election_single_leader_under_concurrency",
                    "kvsql-storage-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )
                check_red(
                    "skip_cp_id_stamp", "shared_control_plane_identity_detects_commingle_and_split_brain",
                    "kvsql-storage-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )
                check_red(
                    "leak_change_value", "sqlkv_pg_change_log_carries_no_secret_values",
                    "kvsql-storage-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )

                # --- server stale-authz fence on live Postgres ---
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} kvsql-server-pg --nocapture --test-threads=1 "
                    "pg_shared_stale_authz_fence_denies_on_missed_invalidation "
                    "pg_shared_revoked_token_denied_across_nodes_without_notify "
                    "pg_shared_stale_graphql_registry_hidden_field_not_served_without_notify 2>&1"
                )
                print(out)
                assert re.search(r"test result: ok\. 3 passed", out), (
                    "kv-sql server PG fence: not all 3 ran (silent skip?)"
                )
                for marker in [
                    "SERVER PG STALE-AUTHZ FENCE OK [postgres]",
                    "SERVER PG REVOKED-ACROSS-NODES OK [postgres]",
                    "SERVER PG GRAPHQL-REGISTRY FENCE OK [postgres]",
                ]:
                    assert marker in out, f"missing kv-sql server fence marker: {marker}"

                check_red(
                    "remove_authz_fence",
                    "shared_stale_authz_fence_denies_on_missed_invalidation "
                    "shared_stale_graphql_registry_hidden_field_not_served_without_notify",
                    "kvsql-server-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )
                check_red(
                    "revert_authz_fail_open", "shared_fail_closed_on_db_unreachable",
                    "kvsql-server-pg", pg_url, "BOATRAMP_TEST_PG_URL",
                )

                # --- MySQL live gate battery ---
                out = machine.succeed(
                    f"BOATRAMP_TEST_MYSQL_URL={my_url} kvsql-storage-mysql --nocapture --test-threads=1 "
                    "sqlkv_mysql_cas_race_has_exactly_one_winner "
                    "sqlkv_mysql_conformance "
                    "sqlkv_mysql_declares_multi_writer "
                    "sqlkv_mysql_change_log_carries_no_secret_values "
                    "mysql_shared_election_single_leader_under_concurrency "
                    "mysql_shared_control_plane_identity_detects_commingle_and_split_brain 2>&1"
                )
                print(out)
                assert re.search(r"test result: ok\. 6 passed", out), (
                    "kv-sql MySQL battery: not all 6 ran (silent skip?)"
                )
                for marker in [
                    "SQLKV MYSQL CONFORMANCE OK [mysql]",
                    "SQLKV MYSQL CAS RACE OK [mysql]",
                    "SQLKV MYSQL MF-6 CUSTODY OK [mysql]",
                    "SQLKV MYSQL SHARED ELECTION OK [mysql]",
                    "SQLKV MYSQL CP IDENTITY OK [mysql]",
                ]:
                    assert marker in out, f"missing kv-sql MySQL marker: {marker}"

                check_red(
                    "drop_cas_predicate", "sqlkv_mysql_cas_race_has_exactly_one_winner",
                    "kvsql-storage-mysql", my_url, "BOATRAMP_TEST_MYSQL_URL",
                )
                check_red(
                    "disable_leader_lock", "mysql_shared_election_single_leader_under_concurrency",
                    "kvsql-storage-mysql", my_url, "BOATRAMP_TEST_MYSQL_URL",
                )
                check_red(
                    "leak_change_value", "sqlkv_mysql_change_log_carries_no_secret_values",
                    "kvsql-storage-mysql", my_url, "BOATRAMP_TEST_MYSQL_URL",
                )

                machine.succeed("docker rm -f kvsql-pg kvsql-mysql || true")
              '';
            };

            # VM tranche (nix/CUTOVER-ci-pool.md "PHASE B (VM tranche)") — ci.yml
            # `test-orm-tenancy-sqlx`'s full live-DB surface (~3113-3562), byte-faithfully: every
            # step's exact test-name/feature-set, "N passed" count, and every marker, in the SAME
            # order ci.yml runs them. The one step that step needs no live service ("Schema-
            # migration MySQL refusal + guard UNIT tests") is left for a future crane-check batch —
            # it isn't gated on /dev/kvm either. The DDL-builder pgvector gate gets its OWN third
            # docker container (a distinct superuser Postgres with the vector extension), exactly
            # mirroring the hosted job's separate `docker run … pgvector/pgvector:pg16` on port 5456.
            test-orm-tenancy-sqlx = vmtest.mkBoatrampVmTest {
              name = "boatramp-test-orm-tenancy-sqlx";
              kind = "gate";
              memoryMB = 6144;
              services = {
                services.boatramp.enable = false;
                # Docker + a SYSTEMD-managed containerd (event-driven readiness, no dockerd
                # 15s managed-containerd timer) — tolerates a loaded nested first boot.
                imports = [ vmtest.dockerDaemonModule ];
                services.dockerRegistry = {
                  enable = true;
                  listenAddress = "127.0.0.1";
                  port = 5000;
                };
                virtualisation.docker.daemon.settings = {
                  registry-mirrors = [ "http://127.0.0.1:5000" ];
                };
                virtualisation.diskSize = 10000;
                environment.systemPackages = [
                  ormSqlxTestBin
                  ormRawsqlConfinementTestBin
                  ormRlsGucTestBin
                  ormRlsNonownerTestBin
                  ormRlsSingleModeTestBin
                  ormRlsAdoptTestBin
                  ormRlsEngageTestBin
                  ormMigrateOwnerRoleTestBin
                  ormDynCredPgTestBin
                  ormDynCredMysqlTestBin
                  ormMigrateRunnerPgTestBin
                  ormRepairReconcileTestBin
                  ormMigrateFunctionTestBin
                  ormMigrateRunnerMysqlTestBin
                  ormDdlBuilderPgvectorTestBin
                  pkgs.skopeo
                ];
                systemd.services.seed-registry = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "docker-registry.service" ];
                  requires = [ "docker-registry.service" ];
                  path = [ pkgs.skopeo ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                  };
                  script = ''
                    set -euo pipefail
                    copy() {
                      skopeo --insecure-policy copy --dest-tls-verify=false --retry-times 3 \
                        "docker-archive:$1" "docker://127.0.0.1:5000/$2"
                    }
                    copy ${exportImportImages.postgres} library/postgres:16
                    copy ${exportImportImages.mysql}    library/mysql:8.0
                    copy ${exportImportImages.pgvector}  pgvector/pgvector:pg16
                  '';
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("docker.service")
                machine.wait_for_unit("docker-registry.service")
                machine.wait_for_unit("seed-registry.service")

                machine.succeed(
                    "docker run -d --name orm-pg -e POSTGRES_USER=boatramp "
                    "-e POSTGRES_PASSWORD=boatramp -e POSTGRES_DB=boatramp postgres:16"
                )
                machine.succeed(
                    "docker run -d --name orm-mysql -e MYSQL_USER=boatramp "
                    "-e MYSQL_PASSWORD=boatramp -e MYSQL_DATABASE=boatramp "
                    "-e MYSQL_ROOT_PASSWORD=boatramp mysql:8.0"
                )
                # The DDL-builder gate's OWN distinct Postgres (pgvector-enabled, the postgres:16
                # service has no pgvector) — mirrors the hosted job's separate container on :5456.
                machine.succeed(
                    "docker run -d --name orm-pgvector -e POSTGRES_PASSWORD=postgres "
                    "pgvector/pgvector:pg16"
                )
                machine.wait_until_succeeds("docker exec orm-pg pg_isready -U boatramp", timeout=120)
                machine.wait_until_succeeds(
                    "docker exec orm-mysql mysqladmin ping -h 127.0.0.1 -uboatramp -pboatramp",
                    timeout=300,
                )
                machine.wait_until_succeeds(
                    "docker exec orm-pgvector pg_isready -U postgres", timeout=120
                )

                pg_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' orm-pg"
                ).strip()
                my_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' orm-mysql"
                ).strip()
                pgvec_ip = machine.succeed(
                    "docker inspect -f "
                    "'{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' orm-pgvector"
                ).strip()
                print(f"pg={pg_ip} mysql={my_ip} pgvector={pgvec_ip}")

                pg_url = f"postgres://boatramp:boatramp@{pg_ip}:5432/boatramp"
                my_url = f"mysql://boatramp:boatramp@{my_ip}:3306/boatramp"
                my_root_url = f"mysql://root:boatramp@{my_ip}:3306/mysql"
                pgvec_url = f"postgres://postgres:postgres@{pgvec_ip}:5432/postgres"

                def run(binname, env):
                    out = machine.succeed(f"{env} {binname} --nocapture --test-threads=1 2>&1")
                    print(out)
                    return out

                def assert_passed(out, n, label):
                    assert re.search(rf"test result: ok\. {n} passed", out), (
                        f"{label}: not all {n} test(s) ran (silent skip?)"
                    )

                def assert_markers(out, markers, label):
                    for m in markers:
                        assert m in out, f"{label}: missing marker: {m}"

                # 1) ORM tenant isolation on real Postgres + MySQL.
                out = run("orm_tenant_isolation_sqlx_live", f"BOATRAMP_TEST_PG_URL={pg_url} BOATRAMP_TEST_MYSQL_URL={my_url} BOATRAMP_TEST_MYSQL_ROOT_URL={my_root_url}")
                assert_passed(out, 2, "orm-tenancy")
                assert_markers(out, [
                    "ORM IN-SITE TENANT ISOLATION OK [postgres]",
                    "ORM IN-SITE TENANT ISOLATION OK [mysql]",
                    "ORM PER-TABLE-KEY TENANCY OK [postgres]",
                    "ORM PER-TABLE-KEY TENANCY OK [mysql]",
                    "ORM TENANT-OR-SESSION DISJUNCT OK [postgres]",
                    "ORM TENANT-OR-SESSION DISJUNCT OK [mysql]",
                    "ORM JSONB LITERAL OK [postgres]",
                    "ORM UPSERT GUARD OK [postgres]",
                    "ORM UPSERT GUARD OK [mysql]",
                    "ORM UPSERT/RETURNING DIALECT OK [postgres]",
                    "ORM UPSERT/RETURNING DIALECT OK [mysql]",
                    "ORM TENANT COLLATION-EXACT OK [postgres]",
                    "ORM TENANT COLLATION-EXACT OK [mysql]",
                    "ORM PUBLIC-SUBSET COLLATION-EXACT OK [postgres]",
                    "ORM PUBLIC-SUBSET COLLATION-EXACT OK [mysql]",
                    "MYSQL UPSERT TRIGGER GUARD OK [mysql]",
                    "SCOPED UNSCOPED-WRITE CROSS-SURFACE OK [postgres]",
                    "SCOPED UNSCOPED-WRITE CROSS-SURFACE OK [mysql]",
                ], "orm-tenancy")

                # 2) Raw-SQL own/session AST confinement on real Postgres + MySQL.
                rawsql_env = f"BOATRAMP_TEST_PG_URL={pg_url} BOATRAMP_TEST_MYSQL_URL={my_url}"
                out = run("rawsql_own_confinement", rawsql_env)
                assert_passed(out, 2, "rawsql-confinement")
                assert_markers(out, [
                    "RAWSQL OWN-CONFINEMENT AST OK [postgres]",
                    "RAWSQL OWN-CONFINEMENT AST OK [mysql]",
                ], "rawsql-confinement")

                # 3) Mutation-verify the raw-SQL confinement gate (each MUST go RED).
                for mut in ["string-marker", "no-confinement"]:
                    machine.fail(
                        f"RAWSQL_CONFINE_MUTATION={mut} {rawsql_env} "
                        f"rawsql_own_confinement --test-threads=1"
                    )
                    print(f"mutation verified RED: {mut}")

                # 4) RLS tenant session GUC backstop on a real non-superuser Postgres role.
                out = run("rls_guc_sqlx_live", f"BOATRAMP_TEST_PG_URL={pg_url}")
                assert_passed(out, 1, "rls-guc")
                assert_markers(out, [
                    "RLS TENANT GUC OK [postgres]",
                    "RLS ALL-READ MARKER OK [postgres]",
                ], "rls-guc")

                # 5) rls_session NON-OWNER runtime tenancy invariant.
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} managed_rls_nonowner_runtime_sqlx_live "
                    "--ignored --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 2, "rls-nonowner")
                assert_markers(out, [
                    "MANAGED RLS NON-OWNER RUNTIME OK [postgres]",
                    "MANAGED RLS SERVE-AS POSTURE OK [postgres]",
                ], "rls-nonowner")

                # 6) rls_session non-superuser app-role tenancy invariant (single-mode + Shared+default).
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} managed_rls_single_mode_sqlx_live "
                    "--ignored --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 3, "rls-single-mode")
                assert_markers(out, [
                    "MANAGED RLS SINGLE-MODE OK [postgres]",
                    "MANAGED RLS SHARED-DEFAULT OK [postgres]",
                    "MANAGED RLS SHARED-DEFAULT CONNECT-LOCKDOWN OK [postgres]",
                ], "rls-single-mode")

                # 7) rls_session ADOPTION on an already-provisioned managed Postgres.
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} rls_adopt_existing_db_live --ignored --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 1, "rls-adopt")
                assert_markers(out, ["RLS ADOPT EXISTING DB OK [postgres]"], "rls-adopt")

                # 8) rls_session ENGAGE on the SERVE path.
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} rls_engage_live "
                    "--ignored --test-threads=1 --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 2, "rls-engage")
                assert_markers(out, [
                    "RLS ENGAGE LIVE OK [provision-then-serve]",
                    "RLS ENGAGE LIVE OK [live-apply]",
                ], "rls-engage")

                # 9) Owner-gated schema-migration owner-role confinement.
                out = run("migrate_owner_role_sqlx_live", f"BOATRAMP_TEST_PG_URL={pg_url}")
                assert_passed(out, 1, "migrate-owner-role")
                assert_markers(out, ["MIGRATE OWNER-ROLE CONFINEMENT OK [postgres]"], "migrate-owner-role")

                # 10) Ownership-safe per-replica DYNAMIC credentials on a real Postgres.
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pg_url} dynamic_creds_ownership_sqlx_live "
                    "--ignored --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 1, "dyncred-pg")
                assert_markers(out, ["DYNAMIC CRED OWNERSHIP OK [postgres]"], "dyncred-pg")

                # 11) Ownership-safe per-replica DYNAMIC credentials on a real MySQL (root creds,
                # the `mysql` system db -- exactly as ci.yml's step connects).
                out = machine.succeed(
                    f"BOATRAMP_TEST_MYSQL_URL={my_root_url} dynamic_creds_mysql_live "
                    "--ignored --nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 1, "dyncred-mysql")
                assert_markers(out, ["DYNAMIC CRED OWNERSHIP OK [mysql]"], "dyncred-mysql")

                # 12) Owner-gated schema-migration SUBSTRATE ledger.
                out = run("migrate_runner_sqlx_live", f"BOATRAMP_TEST_PG_URL={pg_url}")
                assert_passed(out, 1, "migrate-runner-ledger")
                assert_markers(out, ["MIGRATE RUNNER LEDGER OK [postgres]"], "migrate-runner-ledger")

                # 13) Provisioning drift-repair reconcile.
                out = run("repair_reconcile_pg_live", f"BOATRAMP_TEST_PG_URL={pg_url}")
                assert_passed(out, 1, "repair-reconcile")
                assert_markers(out, ["PROVISION REPAIR RECONCILE OK"], "repair-reconcile")

                # 14) Owner-gated schema-migration FUNCTION-STEP path.
                out = run("migrate_function_live", f"BOATRAMP_TEST_PG_URL={pg_url}")
                assert_passed(out, 1, "migrate-function-step")
                assert_markers(out, ["MIGRATE FUNCTION-STEP OK [postgres]"], "migrate-function-step")

                # 15) Schema-migration MySQL parity SUBSTRATE (a DDL identity DISTINCT from the
                # runtime user -- the root creds are passed as separate env vars, never folded into
                # the runtime URL, exactly as ci.yml does).
                out = machine.succeed(
                    f"BOATRAMP_TEST_MYSQL_URL={my_url} BOATRAMP_TEST_MYSQL_ROOT_USER=root "
                    f"BOATRAMP_TEST_MYSQL_ROOT_PASSWORD=boatramp migrate_runner_mysql_live "
                    "--nocapture 2>&1"
                )
                print(out)
                assert_passed(out, 1, "migrate-mysql-parity")
                assert_markers(out, ["MIGRATE MYSQL PARITY OK"], "migrate-mysql-parity")

                # 16) Typed DDL builder tenant-scoped vector, on the dedicated pgvector Postgres.
                out = machine.succeed(
                    f"BOATRAMP_TEST_PG_URL={pgvec_url} ddl_builder_sqlx_live "
                    "--nocapture --test-threads=1 2>&1"
                )
                print(out)
                assert_passed(out, 1, "ddl-builder")
                assert_markers(out, [
                    "DDL BUILDER TENANT-SCOPED KNN OK [postgres]",
                    "DDL BUILDER HNSW INDEX SCAN OK [postgres]",
                ], "ddl-builder")

                machine.succeed("docker rm -f orm-pg orm-mysql orm-pgvector || true")
              '';
            };

            # VM tranche — the boatramp-docker gates (capability.yml `docker-compute-net`,
            # ~1341-1470): per-project-net DNS + cross-project isolation + recreate-on-redeploy +
            # ephemeral default-bridge + long-name SD + alias-upgrade heal + stale-bridge upgrade,
            # guest-log forwarding + secret redaction, and the managed-DB drop/re-provision FLAT
            # named-volume reclaim — all against a REAL docker-in-guest daemon (well-supported in
            # a NixOS VM test; same `virtualisation.docker.enable` shape as export-import-live).
            # alpine:3.20 is a pure test-double (no managed-DB image needed for it); pgvector is
            # only needed for the later managed-DB reconcile step, exactly mirroring the hosted
            # job's own two separate "pre-pull" steps.
            test-boatramp-docker = vmtest.mkBoatrampVmTest {
              name = "boatramp-test-docker";
              kind = "gate";
              # Tolerance for a starved, nested pool (the export-import-live set): a pool run of the
              # managed-DB drop/re-provision step ended in a silent guest reset ~10 min in under
              # CPU PSI ~89%. Two vCPUs so dockerd, the DB container and the test binary don't
              # serialize behind the host's steal, the matching RAM, and 2 h overall + generous
              # per-step guards so steal stretches the run but never fails it (hang guards, not a
              # pass/fail bar).
              globalTimeout = 7200;
              cores = 2;
              memoryMB = 6144;
              services = {
                services.boatramp.enable = false;
                # Docker + a SYSTEMD-managed containerd (event-driven readiness, no dockerd
                # 15s managed-containerd timer) — tolerates a loaded nested first boot.
                imports = [ vmtest.dockerDaemonModule ];
                services.dockerRegistry = {
                  enable = true;
                  listenAddress = "127.0.0.1";
                  port = 5000;
                };
                virtualisation.docker.daemon.settings = {
                  registry-mirrors = [ "http://127.0.0.1:5000" ];
                };
                virtualisation.diskSize = 8000;
                environment.systemPackages = [
                  dockerComputeNetTestBin
                  dockerSingleReconcileTestBin
                  dockerComputeReadinessTestBin
                  dockerDbRelayTestBin
                  dockerOrphanReplicasTestBin
                  pkgs.skopeo
                  # The inter-network guard gate installs and flushes nftables tables.
                  pkgs.nftables
                  # The shim-token restart step: the real node binary, the CLI, and sqlite3 to
                  # remove the node's sealed key record while the node is stopped.
                  self'.packages.default
                  pkgs.curl
                  pkgs.sqlite
                ];
                # The shim-token restart step's node: the real `boatramp serve` (docker backend, a
                # kv shim, a `[secrets]` envelope, the SQLite control-plane KV), started and
                # restarted by the step itself — no `wantedBy`, so it never runs during the other
                # steps. Its replicas are docker containers, which outlive the node process.
                environment.etc."brnode.cfg".text = ''
                  (
                    serve: (
                      addr: "127.0.0.1:8090",
                      data_dir: "/var/lib/brnode/data",
                      kv: (sql: (kind: "sqlite", path: "/var/lib/brnode/kv.db")),
                    ),
                    security: (profile: "single-tenant"),
                    secrets: (envelope: "local"),
                    compute: (kv_shim_url: "http://127.0.0.1:18094"),
                  )
                '';
                systemd.services.brnode = {
                  description = "boatramp node for the shim-token restart gate step";
                  path = [
                    pkgs.docker
                    pkgs.nftables
                    pkgs.iproute2
                  ];
                  serviceConfig = {
                    ExecStart = "${self'.packages.default}/bin/boatramp serve --config /etc/brnode.cfg --kv sql";
                    Restart = "no";
                  };
                };
                # The guard gate's stand-in binding shim on the host (a container must reach it).
                networking.firewall.allowedTCPPorts = [ 18093 ];
                systemd.services.seed-registry = {
                  wantedBy = [ "multi-user.target" ];
                  after = [ "docker-registry.service" ];
                  requires = [ "docker-registry.service" ];
                  path = [ pkgs.skopeo ];
                  serviceConfig = {
                    Type = "oneshot";
                    RemainAfterExit = true;
                  };
                  script = ''
                    set -euo pipefail
                    copy() {
                      skopeo --insecure-policy copy --dest-tls-verify=false --retry-times 3 \
                        "docker-archive:$1" "docker://127.0.0.1:5000/$2"
                    }
                    copy ${exportImportImages.alpine}   library/alpine:3.20
                    copy ${exportImportImages.pgvector}  pgvector/pgvector:pg16
                    copy ${exportImportImages.postgres}  library/postgres:16
                  '';
                };
              };
              testScript = ''
                import re

                machine.wait_for_unit("multi-user.target")
                machine.wait_for_unit("docker.service")
                machine.wait_for_unit("docker-registry.service")
                machine.wait_for_unit("seed-registry.service")

                # 1) Pre-pull the alpine test-double image (mirrors the hosted job's own step).
                machine.succeed("docker pull alpine:3.20", timeout=1800)

                # 2) Per-project-net DNS + cross-project isolation + recreate/resolution +
                # ephemeral default-bridge + long managed-DB SD + alias-upgrade heal + stale-
                # bridge upgrade — the whole docker_live binary, --ignored, no name filter
                # (exactly as the hosted job runs it: a plain "test result: ok" + every marker).
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 docker_live --ignored --nocapture 2>&1",
                    timeout=2400,
                )
                print(out)
                assert re.search(r"test result: ok", out), (
                    "docker compute-net gates did not pass (a failure or silent skip)"
                )
                for marker in [
                    "DOCKER PROJECT-NET DNS + CROSS-PROJECT ISOLATION OK",
                    "DOCKER RECREATE-ON-REDEPLOY + RESOLUTION OK",
                    "DOCKER EPHEMERAL DEFAULT-BRIDGE OK",
                    "DOCKER LONG MANAGED-DB SD OK",
                    "DOCKER MANAGED-DB ALIAS UPGRADE HEAL OK",
                    "DOCKER STALE-BRIDGE UPGRADE OK",
                ]:
                    assert marker in out, f"docker compute-net: missing marker: {marker}"

                # 3) Guest-log forwarding to the shared sink (isolated by test name — it owns the
                # process-global tracing subscriber the assertion captures).
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 docker_live docker_log_forwarding --ignored --nocapture 2>&1",
                    timeout=1200,
                )
                print(out)
                assert re.search(r"test result: ok", out), (
                    "docker guest-log forwarding gate did not pass (a failure or silent skip)"
                )
                assert "DOCKER GUEST-LOG FORWARDING OK" in out, (
                    "docker guest-log forwarding never reached its success marker"
                )

                # 4) Guest-log secret redaction (same isolation reasoning).
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 docker_live docker_log_redaction --ignored --nocapture 2>&1",
                    timeout=1200,
                )
                print(out)
                assert re.search(r"test result: ok", out), (
                    "docker guest-log redaction gate did not pass (a failure or silent skip)"
                )
                assert "DOCKER GUEST-LOG REDACTION OK" in out, (
                    "docker guest-log redaction never reached its success marker"
                )

                # 5) Pre-pull the managed-Postgres (pgvector) image.
                machine.succeed("docker pull pgvector/pgvector:pg16", timeout=1800)

                # 6) Managed-DB drop/re-provision volume reclaim on the docker backend (the FLAT
                # named-volume layout, Finding 1 sibling) — --test-threads=1 so the one launch
                # does not contend; a generous hang guard (steal on a loaded pool stretches it).
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 single_reconcile_docker_live "
                    "--ignored --test-threads=1 --nocapture 2>&1",
                    timeout=2400,
                )
                print(out)
                assert re.search(r"test result: ok", out), (
                    "docker managed-DB re-provision gate did not pass (a failure or silent skip)"
                )
                assert "DOCKER SINGLE RECONCILE OK:" in out, (
                    "docker managed-DB reachable/authenticate never reached its success marker"
                )
                assert "DOCKER SINGLE REPROVISION OK:" in out, (
                    "docker managed-DB drop/re-provision never reached its marker"
                )

                # 6b) Deleted and unclaimed replicas are retired: `compute rm`, a same-name
                # re-create's fresh network, the backstop sweep (grace period; an unlabelled 0.79
                # container reported by default, removed on opt-in; decoys never touched).
                machine.succeed("docker pull postgres:16", timeout=1800)
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 orphan_replicas_docker_live "
                    "--ignored --test-threads=1 --nocapture 2>&1",
                    timeout=1800,
                )
                print(out)
                assert re.search(r"test result: ok\. 1 passed", out), (
                    "docker orphaned-replica gate did not pass (a failure or silent skip)"
                )
                assert "orphan_replicas_docker_live: ALL ASSERTIONS HELD" in out, (
                    "docker orphaned-replica gate never reached its marker"
                )

                # 7) Compute readiness (v0.79.0 item 5): a container binding its port late gets every
                # gateway request HELD until it is ready (zero 502s) — with a declared readiness probe
                # (which also drops the replica while it fails) and with none (the docker backend's own
                # health now requires the port to accept). Uses the pre-pulled alpine:3.20.
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 compute_readiness_docker_live "
                    "--ignored --test-threads=1 --nocapture 2>&1",
                    timeout=1800,
                )
                print(out)
                assert re.search(r"test result: ok\. 2 passed", out), (
                    "compute readiness gate did not pass (a failure or silent skip)"
                )
                for marker in [
                    "COMPUTE READINESS LIVE OK:",
                    "COMPUTE PORT READINESS LIVE OK:",
                ]:
                    assert marker in out, f"compute readiness: missing marker: {marker}"

                # 7b) Shim tokens survive a node restart (v0.79.0). The REAL node: deploy a kv-bound
                # workload, use the shim with the token in the container's environment, restart
                # the node process (the container keeps running) and assert the SAME token
                # authenticates again with the SAME container — not relaunched. Then remove the
                # node's sealed key record (a key change: a lost record, a restored store) and
                # restart: the replica holds a token no key reproduces, so it must be relaunched
                # once and its NEW token authenticate. Checked from the host against the shim's
                # loopback listener (the registry is what a restart empties).
                def kv_container():
                    # Docker may briefly list an outgoing and an incoming container together:
                    # wait (bounded) until exactly one matches.
                    machine.wait_until_succeeds(
                        "test \"$(docker ps -q --no-trunc --filter ancestor=alpine:3.20 "
                        "| while read id; do "
                        "docker inspect -f '{{join .Config.Entrypoint \" \"}} {{join .Config.Cmd \" \"}}' "
                        "\"$id\"; done | grep -c 'sleep 86401')\" = 1",
                        timeout=300,
                    )
                    ids = machine.succeed(
                        "docker ps -q --filter ancestor=alpine:3.20 --no-trunc "
                        "| while read id; do "
                        "docker inspect -f '{{.Id}} {{join .Config.Entrypoint \" \"}} {{join .Config.Cmd \" \"}}' "
                        "\"$id\"; done "
                        "| awk '/sleep 86401/ {print $1}'"
                    ).split()
                    assert len(ids) == 1, f"exactly one kv-bound container expected: {ids}"
                    return ids[0]

                def kv_token(cid):
                    env = machine.succeed(
                        f"docker inspect -f '{{{{range .Config.Env}}}}{{{{println .}}}}{{{{end}}}}' {cid}"
                    )
                    for line in env.splitlines():
                        if line.startswith("BOATRAMP_KV_URL_AUTH_TOKEN="):
                            return line.split("=", 1)[1]
                    raise AssertionError(f"no kv token in the container env: {env}")

                def shim_status(token, method="GET", data=None):
                    body = f"--data-binary {data} " if data else ""
                    return machine.succeed(
                        f"curl -s -o /dev/null -w '%{{http_code}}' -X {method} {body}"
                        f"-H 'Authorization: Bearer {token}' http://127.0.0.1:18094/restart-gate"
                    ).strip()

                machine.succeed("systemctl start brnode")
                machine.wait_for_open_port(8090, timeout=600)
                machine.succeed(
                    "cd /tmp && BOATRAMP_SERVER=http://127.0.0.1:8090 boatramp compute set kvgate "
                    "--image alpine:3.20 --port 0 --entrypoint sleep --entrypoint 86401 "
                    "--bind kv --require-backend docker --pull-policy if-not-present",
                    timeout=300,
                )
                machine.wait_until_succeeds(
                    "docker ps --filter ancestor=alpine:3.20 --format '{{.Command}}' | grep -q 86401",
                    timeout=600,
                )
                cid = kv_container()
                token = kv_token(cid)
                machine.wait_until_succeeds(
                    f"test \"$(curl -s -o /dev/null -w '%{{http_code}}' -X PUT --data-binary v1 "
                    f"-H 'Authorization: Bearer {token}' http://127.0.0.1:18094/restart-gate)\" = 200",
                    timeout=300,
                )

                # (a) Restart with the key kept: same container, same token, authenticates again.
                machine.succeed("systemctl restart brnode")
                machine.wait_for_open_port(8090, timeout=600)
                machine.wait_until_succeeds(
                    f"test \"$(curl -s -o /dev/null -w '%{{http_code}}' "
                    f"-H 'Authorization: Bearer {token}' http://127.0.0.1:18094/restart-gate)\" = 200",
                    timeout=300,
                )
                assert kv_container() == cid, "the replica was relaunched across a key-kept restart"
                assert kv_token(cid) == token

                # (b) A key change: the sealed key record is removed while the node is stopped;
                # the node creates a new key, and the replica (whose token the old key minted) is
                # relaunched once with a fresh token that authenticates.
                machine.succeed("systemctl stop brnode")
                removed = machine.succeed(
                    "sqlite3 /var/lib/brnode/kv.db "
                    "\"DELETE FROM kv WHERE CAST(key AS TEXT) LIKE 'node-secrets/%/shim-token-key'; "
                    "SELECT changes();\""
                ).strip()
                assert removed == "1", f"the sealed shim key record was not found: {removed!r}"
                machine.succeed("systemctl start brnode")
                machine.wait_for_open_port(8090, timeout=600)
                machine.wait_until_succeeds(
                    f"docker ps -q --no-trunc --filter ancestor=alpine:3.20 | grep -v {cid} "
                    "| xargs -r docker inspect -f '{{.Config.Entrypoint}} {{.Config.Cmd}}' | grep -q 86401",
                    timeout=600,
                )
                new_cid = kv_container()
                assert new_cid != cid, "the replica was not relaunched after the key changed"
                new_token = kv_token(new_cid)
                assert new_token != token
                machine.wait_until_succeeds(
                    f"test \"$(curl -s -o /dev/null -w '%{{http_code}}' "
                    f"-H 'Authorization: Bearer {new_token}' http://127.0.0.1:18094/restart-gate)\" = 200",
                    timeout=300,
                )
                assert shim_status(token) == "401", "the old token must not authenticate"
                print("DOCKER SHIM TOKEN SURVIVES NODE RESTART OK: same container + token after a "
                      "key-kept restart; relaunched with a fresh token after a key change")

                # Leave nothing behind for the last step: the node, its container, its network,
                # and the guard table its reconcile installed.
                machine.succeed("systemctl stop brnode")
                machine.succeed(f"docker rm -f {new_cid}")
                machine.succeed(
                    "docker network ls -q --filter label=boatramp.project=default "
                    "| xargs -r docker network rm || true"
                )
                machine.succeed("nft delete table inet boatramp_dkr_guard 2>/dev/null || true")

                # 8) LAST (it flushes the host's whole nftables ruleset, Docker's own rules
                # included): boatramp's inter-network guard keeps two projects apart after the
                # flush, back within one tick, same-project and container->host reach unaffected.
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER_GUARD=1 BOATRAMP_TEST_SHIM_PORT=18093 docker_live "
                    "docker_network_guard --ignored --test-threads=1 --nocapture 2>&1",
                    timeout=1200,
                )
                print(out)
                assert re.search(r"test result: ok\. 1 passed", out), (
                    "docker inter-network guard gate did not pass (a failure or silent skip)"
                )
                assert "DOCKER NETWORK GUARD OK" in out, (
                    "docker inter-network guard never reached its marker"
                )

                # 8) The database relay (it too flushes the ruleset at its end). Restart dockerd
                # first so Docker's own rules, flushed by step 7, are back.
                machine.succeed("systemctl restart docker.service")
                machine.wait_for_unit("docker.service")
                machine.succeed("docker pull postgres:16")
                out = machine.succeed(
                    "BOATRAMP_TEST_DOCKER=1 BOATRAMP_BIN=${self'.packages.default}/bin/boatramp "
                    "db_relay_docker_live --ignored --test-threads=1 --nocapture 2>&1",
                    timeout=1800,
                )
                print(out)
                assert re.search(r"test result: ok\. 1 passed", out), (
                    "docker database relay gate did not pass (a failure or silent skip)"
                )
                assert "DB RELAY DOCKER OK" in out, "docker database relay never reached its marker"
              '';
            };
          }
          # Durable Gap-B gate (compute-net-turnkey). Boot a NixOS VM that DEPLOYS the
          # boatramp module (compute = true + computeShimUrls, so the firewall port is
          # AUTO-DERIVED from the shim URL — the single-source path S1), then assert on a
          # REAL booted kernel that the module's realized compute-firewall ADMITS the
          # container->shim data plane on the boatramp compute bridges (the per-project
          # `boatramp-*`/`boatramp-+` bridge AND the static `br-boatramp`) while DROPPING
          # the same shim port OFF-NODE (a peer on a non-boatramp interface), even though
          # the shim binds 0.0.0.0 — so the firewall, not the bind scope, is what gates
          # off-node. Parameterized over the firewall backend so BOTH the iptables and the
          # nftables (M1) paths are exercised live, plus a `compute = false` variant that
          # proves the v0.69.1 ungating live — a DOCKER-ONLY node (no cap/sandbox relaxation)
          # still gets the admit rule + the exported shim env. A stub `package` keeps the
          # Rust binary out of the closure: this gate verifies the firewall seam, which the
          # module realizes independently of the server process. The "container" is a child netns
          # on a boatramp-named kernel bridge — faithful to what the firewall MATCHES (the
          # interface name); the docker-specific host.docker.internal rewrite is covered by
          # the boatramp-docker unit tests + the live lighthouse gate (scripts/compute-net-turnkey-gate.sh).
          // lib.optionalAttrs pkgs.stdenv.isLinux (
            let
              cntPort = 18090;
              mkComputeNetTurnkeyVm =
                {
                  nftables,
                  # v0.69.1: with `compute = false` (a DOCKER-ONLY node) the firewall admit
                  # rule + shim env must STILL fire — the docker backend needs no cap/sandbox
                  # relaxation. The test script is identical; only the gate shape changes.
                  compute ? true,
                }:
                let
                  rulesetCmd = if nftables then "${pkgs.nftables}/bin/nft list ruleset" else "iptables -S";
                  suffix = (if nftables then "nftables" else "iptables") + (if compute then "" else "-nocompute");
                in
                # Through `mkBoatrampVmTest` like every VM gate (stress-tolerant guest, heartbeat,
                # qemu-exit postmortem); `services` overrides its service defaults (stub package,
                # `compute`, the shim URL) and `peer` rides in as an extra node.
                vmtest.mkBoatrampVmTest {
                  name = "boatramp-compute-net-turnkey-${suffix}";
                  kind = "gate";
                  services =
                    { pkgs, ... }:
                    {
                      networking.nftables.enable = nftables;
                      services.boatramp = {
                        enable = true;
                        inherit compute;
                        # Single source: the shim URL both configures the server (env) and
                        # auto-derives the firewall port opened on the boatramp bridges —
                        # and (v0.69.1) does so independently of `compute`.
                        computeShimUrls.kv = "http://10.77.0.1:${toString cntPort}";
                        # Stub binary — this gate is about the firewall, not the process.
                        package = pkgs.writeShellScriptBin "boatramp" "exec ${pkgs.coreutils}/bin/sleep infinity";
                        configFile = pkgs.writeText "boatramp.cfg" ''
                          (serve: (addr: "127.0.0.1:8080", data_dir: "/var/lib/boatramp/data"))
                        '';
                      };
                      environment.systemPackages = [
                        pkgs.iproute2
                        pkgs.curl
                      ];
                    };
                  extraNodes = {
                    peer =
                      { pkgs, ... }:
                      {
                        environment.systemPackages = [
                          pkgs.curl
                          pkgs.iputils
                        ];
                      };
                  };
                  testScript = ''
                    start_all()
                    # Wait until the firewall (whichever backend) has applied the module's
                    # boatramp admit rule — robust across the iptables/nftables unit split.
                    machine.wait_until_succeeds("${rulesetCmd} | grep -q 'boatramp-'")
                    peer.wait_until_succeeds("ping -c1 -W2 machine")

                    # Record the realized rule for the log.
                    print(machine.succeed("${rulesetCmd} | grep -i boatramp || true"))

                    # Single source: the shim URL is ALSO exported to the server unit, on a
                    # real booted systemd — independent of `compute` (v0.69.1).
                    machine.succeed(
                        "systemctl show boatramp.service -p Environment | "
                        "grep -q 'BOATRAMP_COMPUTE_KV_SHIM_URL=http://10.77.0.1:${toString cntPort}'"
                    )${
                      lib.optionalString (!compute) ''


                        # Regression-lock (Security belt-and-suspenders): a `compute = false`
                        # (docker-only) node gets the shim env + firewall ABOVE, but NONE of the
                        # native-backend privilege relaxation — "turnkey networking with a tight
                        # sandbox". Assert the native-only caps + device access are ABSENT, not just
                        # that the shim seam is present.
                        # NOTE: `systemctl show -p AmbientCapabilities` prints caps LOWERCASE
                        # (`cap_net_bind_service`), so compare lowercased on both sides — an
                        # uppercase `"CAP_SYS_ADMIN" not in amb` would be VACUOUSLY true (false-green).
                        amb = machine.succeed("systemctl show boatramp.service -p AmbientCapabilities").lower()
                        assert "cap_net_bind_service" in amb, f"compute=false must keep the bind-service cap: {amb!r}"
                        assert "cap_sys_admin" not in amb, f"compute=false must NOT grant CAP_SYS_ADMIN: {amb!r}"
                        assert "cap_net_admin" not in amb, f"compute=false must NOT grant CAP_NET_ADMIN: {amb!r}"
                        # `ProtectClock = true` always adds a benign `char-rtc r` to DeviceAllow
                        # (RTC read, regardless of compute); the genuinely compute-gated devices are
                        # `/dev/kvm` + `/dev/net/tun`, so assert only those are absent (char-rtc is fine).
                        dev = machine.succeed("systemctl show boatramp.service -p DeviceAllow")
                        assert "kvm" not in dev and "tun" not in dev, f"compute=false must have no kvm/tun DeviceAllow: {dev!r}"
                      ''
                    }

                    # Per-project docker bridge (matches boatramp-* / boatramp-+) + a
                    # "container" child netns reaching the host over that bridge.
                    machine.succeed("ip netns add cnet")
                    machine.succeed("ip -n cnet link set lo up")
                    machine.succeed("ip link add name boatramp-vmt01 type bridge")
                    machine.succeed("ip addr add 10.77.0.1/24 dev boatramp-vmt01")
                    machine.succeed("ip link set boatramp-vmt01 up")
                    machine.succeed("ip link add vh type veth peer name vc")
                    machine.succeed("ip link set vh master boatramp-vmt01")
                    machine.succeed("ip link set vh up")
                    machine.succeed("ip link set vc netns cnet")
                    machine.succeed("ip -n cnet addr add 10.77.0.2/24 dev vc")
                    machine.succeed("ip -n cnet link set vc up")
                    machine.succeed("ip -n cnet route add default via 10.77.0.1")

                    # Static native-container/firecracker bridge br-boatramp + a 2nd veth.
                    machine.succeed("ip link add name br-boatramp type bridge")
                    machine.succeed("ip addr add 10.78.0.1/24 dev br-boatramp")
                    machine.succeed("ip link set br-boatramp up")
                    machine.succeed("ip link add vh2 type veth peer name vc2")
                    machine.succeed("ip link set vh2 master br-boatramp")
                    machine.succeed("ip link set vh2 up")
                    machine.succeed("ip link set vc2 netns cnet")
                    machine.succeed("ip -n cnet addr add 10.78.0.2/24 dev vc2")
                    machine.succeed("ip -n cnet link set vc2 up")

                    # Shim on 0.0.0.0 so ONLY the firewall gates off-node.
                    machine.succeed(
                        "systemd-run --unit=shim --collect "
                        "${pkgs.python3}/bin/python3 -m http.server ${toString cntPort} --bind 0.0.0.0"
                    )
                    machine.wait_until_succeeds("curl -fsS -m 2 -o /dev/null http://10.77.0.1:${toString cntPort}/")

                    # ADMIT: the container reaches the shim over BOTH boatramp bridges.
                    machine.succeed("ip netns exec cnet curl -fsS -m 5 -o /dev/null http://10.77.0.1:${toString cntPort}/")
                    machine.succeed("ip netns exec cnet curl -fsS -m 5 -o /dev/null http://10.78.0.1:${toString cntPort}/")

                    # OFF-NODE: a peer on a non-boatramp interface (eth1) must be DROPPED,
                    # though the shim listens on 0.0.0.0 — the admit rule is scoped to the
                    # boatramp bridges only.
                    peer.fail("curl -fsS -m 5 -o /dev/null http://machine:${toString cntPort}/")
                  '';
                };
            in
            {
              compute-net-turnkey-vm-iptables = mkComputeNetTurnkeyVm { nftables = false; };
              compute-net-turnkey-vm-nftables = mkComputeNetTurnkeyVm { nftables = true; };
              # v0.69.1: a DOCKER-ONLY node (`compute = false`) must STILL get the admit
              # rule + shim env live on a real kernel. The firewall ungating is backend-
              # agnostic, so one live backend (nftables, the M1 path) proves it end-to-end;
              # both backends' compute=false eval is covered by `compute-firewall-eval`.
              compute-net-turnkey-vm-nocompute = mkComputeNetTurnkeyVm {
                nftables = true;
                compute = false;
              };
            }
          );

          # ---- Git hooks -----------------------------------------------------
          # `nix develop` (or `direnv allow`, via ./.envrc) installs these into
          # .git/hooks; `nix flake check` runs them as a check too. Together they
          # mirror CI's fast `fmt · typos · bans` job — rustfmt + typos + the
          # anyhow ban — so a drift caught by that job is caught locally *before*
          # it is pushed (which is exactly how the earlier fmt/typos red slipped
          # in: those commits were made without entering the dev shell, so the
          # hook was never installed). Clippy is intentionally NOT here — it's the
          # crane `checks.clippy` above (the hook's bare `cargo clippy` fails
          # offline in the flake-check sandbox); devs still get it via CI.
          pre-commit.settings.hooks = {
            rustfmt = {
              enable = true;
              packageOverrides.cargo = rustToolchain;
              packageOverrides.rustfmt = rustToolchain;
            };
            nixfmt-rfc-style.enable = true;
            taplo.enable = true;
            typos.enable = true;
            # Mirror CI's "Ban the anyhow crate" step (see `banAnyhow` above).
            ban-anyhow = {
              enable = true;
              name = "ban the anyhow crate";
              entry = "${banAnyhow}";
              language = "system";
              files = "\\.(rs|toml)$";
              pass_filenames = false;
            };
            # Standing rule: block AI-authorship/attribution trailers (see the
            # `forbidAiTrailers*` scripts above). commit-msg is the primary gate;
            # pre-push catches anything that bypassed it.
            forbid-ai-trailers-msg = {
              enable = true;
              name = "block AI-attribution trailers (commit message)";
              entry = "${forbidAiTrailersMsg}";
              language = "system";
              stages = [ "commit-msg" ];
              # commit-msg passes the message file as the arg ONLY when pass_filenames
              # is true; with false the script sees no file and checks nothing.
              pass_filenames = true;
            };
            forbid-ai-trailers-push = {
              enable = true;
              name = "block AI-attribution trailers (pre-push)";
              entry = "${forbidAiTrailersPush}";
              language = "system";
              stages = [ "pre-push" ];
              pass_filenames = false;
              always_run = true;
            };
          };
        };

      # ---- Flake-level (system-independent) outputs ----------------------
      # An overlay exposing `boatramp` built with **stock nixpkgs** `rustPlatform`
      # (so a downstream flake needs no rust-overlay), plus the NixOS service
      # module. Consume from a downstream flake:
      #   imports = [ inputs.boatramp.nixosModules.default ];
      #   nixpkgs.overlays = [ inputs.boatramp.overlays.default ];
      #   services.boatramp.enable = true;
      flake = {
        overlays.default = final: _prev: {
          boatramp = final.callPackage ./nix/package.nix { };
        };
        nixosModules.default = import ./nix/nixos-module.nix;
      };
    };
}
