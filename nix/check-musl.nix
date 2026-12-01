# A `nix flake check` derivation that builds the whole workspace for the shipped
# `<host-arch>-unknown-linux-musl` target and then either CLIPPY-lints it or RUNS its
# test suite, selected by `operation` ("clippy" | "test"):
#
#   * `operation = "clippy"` (default) — the compile backstop the per-push CI can't afford
#     (all-features cross-compiled to musl is ~2.5h on a stock runner and evicts from
#     GitHub's 10 GB cache). Clippy compiles every dependency + type-checks every workspace
#     crate for musl, catching a musl-only build break (e.g. a dep constructing `cmsghdr`
#     without musl's private fields) that sails through a glibc gate.
#   * `operation = "test"` — RUN the shipped-surface tests on the real musl libc (e.g. the
#     lean `fs,slatedb` lane), the same `cargo-zigbuild test … --target …-musl` the hosted
#     CI job runs, but as a cached, `nix build`-able flake check. Only sandbox-safe tests
#     belong here (no network/privilege); network/live gates run in the NixOS-VM framework.
#
# One parameterized path (crane dependency-split + cargo-zigbuild) so clippy and test share
# the musl/zig/offline machinery; the only differing seam is the cargo op + its flags.
#
# Build shape (crane, dependency-split — see also ./nix/package-musl.nix):
#   * `buildDepsOnly` compiles the heavy third-party closure (wasmtime, cranelift, cedar, …)
#     ONCE, keyed on `Cargo.lock`'s dependency graph via crane's dummified sources. A boatramp
#     code/version bump touches boatramp's own crates only, NOT the dep graph, so this layer is
#     a cache hit across releases instead of a ~30-40 min from-scratch recompile.
#   * the clippy/test stage reuses that `cargoArtifacts` and only recompiles boatramp's crates.
# cargo-zigbuild supplies the musl C cross-toolchain (aws-lc-sys/ring/sqlite vendored C)
# transparently; crane vendors the Rust deps + writes the offline cargo config, so the whole
# thing stays hermetic + offline in the sandbox. The dep layer uses `--workspace --all-targets`
# (a superset covering both ops) so a given feature set's `cargoArtifacts` is shared; a flag
# drift between the dep layer and the run stage would silently invalidate the dep cache.
{
  lib,
  stdenv,
  craneLib,
  # The cleaned whole-workspace source (from flake.nix `workspaceSrc`), shared with the
  # glibc clippy check and the static musl binary so all three key off the same tree.
  src,
  cargo-zigbuild,
  zig,
  pkg-config,
  cmake,
  nasm,
  llvmPackages,
  openssl,
  # A CA bundle for the test op: the hermetic sandbox has no system cert store, so
  # client-construction tests that load native roots (aws-smithy/reqwest + rustls) panic
  # ("no valid root certificates parsed"). Pointing SSL_CERT_FILE at this fixes them.
  cacert,
  # "clippy" (default — the compile backstop) or "test" (run the suite on musl).
  operation ? "clippy",
  # Which feature set to build. Defaults to the whole matrix; a caller passes a lighter
  # set (e.g. "--no-default-features --features boatramp/fs,boatramp/slatedb") for a lane.
  cargoFeatures ? "--all-features",
  # Extra `cargo test` args for the test op — e.g. `--exclude boatramp-docker` to route a
  # package whose tests need a real daemon (Docker) to the NixOS-VM path instead of the
  # hermetic sandbox. Appended after `--workspace`.
  excludePackages ? "",
}:
let
  target = "${stdenv.hostPlatform.parsed.cpu.name}-unknown-linux-musl";

  commonArgs = {
    inherit src;
    # The root Cargo.toml is a virtual workspace (no `[package]`), so name the
    # derivation explicitly — crane can't infer it (same reason as flake.nix's
    # glibc `clippyArgs`). `operation` keeps the clippy derivation's name (and so its
    # drvPath + cache key) byte-identical to before this file grew the `test` arm.
    pname = "boatramp-musl-${operation}";
    version = "0.1.0";
    # crane's own check phase is off; the op runs in `buildPhaseCargoCommand` below.
    doCheck = false;

    nativeBuildInputs = [
      pkg-config
      cmake
      nasm
      cargo-zigbuild
      zig
    ];
    buildInputs = [ openssl ];
    LIBCLANG_PATH = lib.makeLibraryPath [ llvmPackages.libclang.lib ];

    # cargo-zigbuild reads the target from `--target` on the command line; export it
    # too so crane's artifact-install plumbing agrees on which `target/<triple>` dir
    # to carry between the dep layer and the run stage.
    CARGO_BUILD_TARGET = target;

    # zig needs a writable global cache; the sandbox $HOME is not writable by default.
    preBuild = ''
      export HOME="$TMPDIR"
      export XDG_CACHE_HOME="$TMPDIR/.cache"
      mkdir -p "$XDG_CACHE_HOME"
    '';
  }
  // lib.optionalAttrs (operation == "test") {
    # Mirror the hosted CI's lean build env (ci.yml: `CARGO_PROFILE_*_DEBUG=0`,
    # `CARGO_INCREMENTAL=0`): strip debuginfo + disable incremental so the musl build
    # artifacts stay small. The cold lean build hit `No space left on device` at the
    # default debuginfo=2 (dep closure + workspace with full debug info). No effect on
    # test RESULTS (debuginfo only affects backtraces). Applied to `test` only so the
    # clippy derivation's env — and its cached ~2.5h dep layer — is left untouched.
    CARGO_PROFILE_DEV_DEBUG = "0";
    CARGO_PROFILE_TEST_DEBUG = "0";
    CARGO_INCREMENTAL = "0";
    # The hermetic sandbox has no system trust store; point rustls/openssl at a real CA
    # bundle so client-construction tests (aws-smithy/reqwest native roots) don't panic.
    SSL_CERT_FILE = "${cacert}/etc/ssl/certs/ca-bundle.crt";
    SSL_CERT_DIR = "${cacert}/etc/ssl/certs";
  };

  # Layer 1 — the third-party dependency closure for musl, compiled once and cached.
  # crane dummifies the workspace sources (Cargo.{toml,lock} only), so this is keyed on
  # the dependency graph, not on boatramp's own code: a version bump substitutes it.
  # Operation-independent (`--all-targets` covers both lib/bins and test harnesses), so a
  # given `cargoFeatures` yields ONE shared dep layer.
  cargoArtifacts = craneLib.buildDepsOnly (
    commonArgs
    // {
      buildPhaseCargoCommand = ''
        echo "=== cargo-zigbuild build DEPS (${cargoFeatures}) for ${target} ==="
        cargo zigbuild --offline \
          --target ${target} \
          --workspace --all-targets \
          ${cargoFeatures}
      '';
    }
  );

  # Layer 2 — the op-specific run stage, reusing the cached deps. Only boatramp's own
  # crates recompile here. `mkCargoDerivation` (not `cargoClippy`/`cargoNextest`) so we
  # drive the op through cargo-zigbuild under the zig CC/linker env, exactly as the dep
  # layer built the deps.
  buildCmd =
    if operation == "test" then
      ''
        echo "=== cargo-zigbuild test (${cargoFeatures}) for ${target} ==="
        cargo-zigbuild test --offline \
          --target ${target} \
          --workspace ${excludePackages} \
          ${cargoFeatures} \
          --no-fail-fast
      ''
    else
      ''
        echo "=== cargo-zigbuild clippy (${cargoFeatures}) for ${target} ==="
        cargo-zigbuild clippy --offline \
          --target ${target} \
          --workspace --all-targets \
          ${cargoFeatures} \
          -- -D warnings
      '';
  resultMarker =
    if operation == "test" then
      "tests passed for ${target} (${cargoFeatures})"
    else
      "clippy clean for ${target} (${cargoFeatures})";
in
craneLib.mkCargoDerivation (
  commonArgs
  // {
    inherit cargoArtifacts;
    pnameSuffix = "-${operation}";
    # Only the dep layer needs to export its `target/` dir; the run result is a marker.
    doInstallCargoArtifacts = false;
    buildPhaseCargoCommand = buildCmd;
    installPhaseCommand = ''
      mkdir -p "$out"
      echo "${resultMarker}" > "$out/result"
    '';
    meta = {
      description = "Workspace ${operation} for the shipped musl target (flake check)";
      platforms = lib.platforms.linux;
    };
  }
)
