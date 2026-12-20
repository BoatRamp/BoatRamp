# A `nix flake check` derivation that builds boatramp for the shipped
# `<host-arch>-unknown-linux-musl` target and then either CLIPPY-lints it or RUNS a test
# battery, selected by `operation` ("clippy" | "test"):
#
#   * `operation = "clippy"` (default) — the compile backstop the per-push CI can't afford
#     (all-features cross-compiled to musl is ~2.5h on a stock runner and evicts from
#     GitHub's 10 GB cache). Clippy compiles every dependency + type-checks every workspace
#     crate for musl, catching a musl-only build break (e.g. a dep constructing `cmsghdr`
#     without musl's private fields) that sails through a glibc gate.
#   * `operation = "test"` — RUN tests on the real musl libc, the same `cargo-zigbuild test
#     … --target …-musl` the hosted CI jobs run, but as a cached, `nix build`-able flake
#     check. Two shapes:
#       - WHOLE-WORKSPACE (default): `--workspace ${excludePackages} ${cargoFeatures}` (the
#         lean fs+slatedb lane).
#       - SCOPED (`cargoSelect` set): a single job's exact `-p <pkg> --features <X>` scope +
#         `testFilter` (the `--lib <names>` / `--test <name> -- …` part) + an optional
#         `assertMarker` the test prints on success (anti-silent-skip: a filter that matches
#         nothing exits 0 with "0 passed", a false green — the marker grep catches that).
#     Only sandbox-safe tests belong here (no daemon/network/privilege); docker/live/real-DB
#     gates route to the NixOS-VM framework.
#
# One parameterized path (crane dependency-split + cargo-zigbuild) so clippy and every test
# lane share the musl/zig/offline machinery; the differing seam is the cargo op + its scope.
#
# Build shape (crane, dependency-split — see also ./nix/package-musl.nix): `buildDepsOnly`
# compiles the heavy third-party closure (wasmtime, cranelift, cedar, …) ONCE per
# (scope, features), keyed on the dep graph via crane's dummified sources, then the run stage
# reuses that `cargoArtifacts` and only recompiles boatramp's own crates. cargo-zigbuild
# supplies the musl C cross-toolchain; crane vendors the Rust deps + writes the offline cargo
# config, so it stays hermetic + offline. The dep layer and the run stage share the same
# scope/features so the cached artifacts match (a flag drift silently invalidates the cache).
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
  # "clippy" (default — the compile backstop) or "test" (run a battery on musl).
  operation ? "clippy",
  # Clippy / whole-workspace-test feature set. A caller passes a lighter set (e.g.
  # "--no-default-features --features boatramp/fs,boatramp/slatedb") for a lane.
  cargoFeatures ? "--all-features",
  # Whole-workspace test: packages to exclude (route a daemon-dependent pkg to the VM path),
  # e.g. "--exclude boatramp-docker". Appended after `--workspace`.
  excludePackages ? "",
  # Whole-workspace test: space-separated test names to `--skip` — for wall-clock-TIMING
  # tests that flake under the pool's parallel-build contention (the hermetic crane check
  # starves them). Route these to a non-contended tier (Phase-2 VM / nightly / lighthouse),
  # matching how the sibling promote-splice gate was moved off the per-push gate.
  skipTests ? "",
  # SCOPED test (null ⇒ whole-workspace): the `-p <pkg> --features <X>` selector shared by
  # the dep layer and the run stage, e.g. "-p boatramp-server --features handlers,oidc".
  cargoSelect ? null,
  # SCOPED test: the run-only test selector appended after `cargoSelect`, e.g.
  # "--lib gdc_target_read_isolates… -- --ignored --nocapture".
  testFilter ? "",
  # SCOPED test: a success marker the test prints; the run fails if it's absent (catches a
  # filter that matched nothing → "0 passed" → false green). Empty ⇒ exit-code only.
  assertMarker ? "",
  # SCOPED test: anti-silent-drop tripwire. The minimum LIVE test count for this `cargoSelect`
  # scope (mirrors ci.yml's `.github/test-count-baseline` floors). After the run, `-- --list`
  # re-enumerates the built test binaries and the count must be >= this floor — a feature-gate
  # / `#[cfg]` mistake that silently drops a whole module shrinks the count and FAILS the gate
  # instead of passing quietly (how the GraphQL surface once went dark). null ⇒ no floor.
  testCountFloor ? null,
  # SCOPED test: a LIST of success markers, each of which must appear in the run log — for a
  # GROUPED check that runs several named sub-gates in one `cargo test` invocation (several
  # test-name filters in `testFilter`). Every marker is asserted; a missing one (a skipped or
  # failed gate in the group) fails the build. Complements single `assertMarker`.
  assertMarkers ? [ ],
  # SCOPED test: a MUTATION "has-teeth" guard (the #503 convention). After the base run passes, the
  # SAME test is re-run once per mutation with `<mutationEnv>=<mut>` set; each re-run MUST FAIL — a
  # PASS under mutation means the gate is hollow (the security property isn't actually enforced), so
  # the check fails. `mutationEnv` is the env var that selects the mutation (e.g.
  # BOATRAMP_RECORDVERIFY_MUTATION); `mutations` is the list of mutation names. Empty ⇒ no guard.
  mutationEnv ? "",
  mutations ? [ ],
  # SCOPED test: the GENERAL mutation form, for gates whose mutations don't fit the single
  # `mutationEnv` + value-list shape above: a group that arms SEVERAL env vars (e.g. an `engine`
  # check whose blob/tcp-egress sub-gates each read a different `BOATRAMP_*_MUTATION`), a
  # `BOATRAMP_*_MUTATE_<name>=1` var whose NAME encodes the mutation, a mutation that re-runs a
  # NARROWER test filter than the base, or a POSITIVE mutation (one that must still PASS but flip to
  # a different behavior, printing a distinct marker — the tcp-egress opportunistic-on-pull proof).
  # Each entry is `{ env, val, filter ? testFilter, expect ? "fail", marker ? "" }`:
  #   * expect = "fail" (default): `env <env>=<val> cargo test … <filter>` MUST exit non-zero
  #     (a PASS = a hollow gate -> the check fails), exactly like the simple `mutations` loop.
  #   * expect = "pass": the SAME run MUST exit zero AND print `marker` (the structural positive
  #     proof — the mutation flips behavior without breaking the test).
  # `filter` defaults to the base `testFilter`; set it to re-run a single named test. Composes with
  # the simple `mutationEnv`/`mutations` loop (both run). Empty ⇒ not used.
  mutationsFull ? [ ],
  # Build for the native GLIBC target with the plain toolchain instead of cross-compiling to musl
  # via cargo-zigbuild. For the handful of host-toolchain gates (e.g. the SlateDB WAL-recovery
  # battery, which SIGSEGVs on musl teardown and is run on the host on purpose). glibc=false keeps
  # the exact musl/cargo-zigbuild path unchanged.
  useGlibc ? false,
  # WHOLE-WORKSPACE test: restrict the RUN to `--lib` (workspace lib tests only), excluding the
  # integration `*_live.rs` binaries — those are #[ignore]d LIVE gates (Phase B) that crash on
  # teardown in the hermetic sandbox. The dep layer still builds `--all-targets`; only the run
  # narrows. No effect on the scoped path.
  libOnly ? false,
}:
let
  arch = stdenv.hostPlatform.parsed.cpu.name;
  target = if useGlibc then "${arch}-unknown-linux-gnu" else "${arch}-unknown-linux-musl";
  # Dep-layer and run-stage command verbs: plain `cargo` natively vs `cargo[-]zigbuild` for musl.
  # NB: only the COMMAND lines interpolate these — the `echo ===` lines stay literal
  # "cargo-zigbuild …" so that for glibc=false the `buildPhaseCargoCommand` string is
  # BYTE-IDENTICAL to the pre-glibc version and the ~2.5h attic-cached musl dep/clippy
  # derivations are still cache hits (a text change here would invalidate them → cold rebuild).
  depVerb = if useGlibc then "cargo build" else "cargo zigbuild";
  runBin = if useGlibc then "cargo" else "cargo-zigbuild";
  scoped = operation == "test" && cargoSelect != null;

  commonArgs = {
    inherit src;
    # The root Cargo.toml is a virtual workspace (no `[package]`), so name the derivation
    # explicitly — crane can't infer it. `operation`/`cargoSelect` keep the clippy and
    # whole-workspace-test derivation names (and cache keys) stable; a scoped check gets a
    # distinct name from its selector.
    pname =
      let
        libc = if useGlibc then "glibc" else "musl";
      in
      if scoped then
        "boatramp-${libc}-test-${builtins.hashString "sha1" cargoSelect}"
      else
        "boatramp-${libc}-${operation}";
    version = "0.1.0";
    # crane's own check phase is off; the op runs in `buildPhaseCargoCommand` below.
    doCheck = false;

    # cargo-zigbuild + zig only cross-compile to musl; the native glibc build uses the plain toolchain.
    nativeBuildInputs = [
      pkg-config
      cmake
      nasm
    ]
    ++ lib.optionals (!useGlibc) [
      cargo-zigbuild
      zig
    ];
    buildInputs = [ openssl ];
    LIBCLANG_PATH = lib.makeLibraryPath [ llvmPackages.libclang.lib ];

    # cargo-zigbuild reads the target from `--target` on the command line; export it too so
    # crane's artifact-install plumbing agrees on which `target/<triple>` dir to carry.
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
    # artifacts stay small (the cold lean build hit `No space left on device` at debuginfo=2).
    # No effect on test RESULTS. Applied to `test` only so the clippy derivation's env — and
    # its cached ~2.5h dep layer — is left untouched.
    CARGO_PROFILE_DEV_DEBUG = "0";
    CARGO_PROFILE_TEST_DEBUG = "0";
    CARGO_INCREMENTAL = "0";
    # The hermetic sandbox has no system trust store; point rustls/openssl at a real CA
    # bundle so client-construction tests (aws-smithy/reqwest native roots) don't panic.
    SSL_CERT_FILE = "${cacert}/etc/ssl/certs/ca-bundle.crt";
    SSL_CERT_DIR = "${cacert}/etc/ssl/certs";
  };

  # Layer 1 — the third-party dependency closure for musl, compiled once and cached, keyed on
  # the dep graph (crane dummifies the sources). Scope/features match the run stage so the
  # artifacts are reused, not rebuilt.
  depCmd =
    if scoped then
      ''
        echo "=== cargo-zigbuild build DEPS (${cargoSelect}) for ${target} ==="
        ${depVerb} --offline \
          --target ${target} \
          ${cargoSelect} --tests
      ''
    else
      ''
        echo "=== cargo-zigbuild build DEPS (${cargoFeatures}) for ${target} ==="
        ${depVerb} --offline \
          --target ${target} \
          --workspace --all-targets \
          ${cargoFeatures}
      '';
  cargoArtifacts = craneLib.buildDepsOnly (commonArgs // { buildPhaseCargoCommand = depCmd; });

  # Layer 2 — the op-specific run stage, reusing the cached deps. `mkCargoDerivation` (not
  # `cargoClippy`/`cargoNextest`) so we drive the op through cargo-zigbuild under the zig
  # CC/linker env, exactly as the dep layer built the deps.
  buildCmd =
    if operation != "test" then
      ''
        echo "=== cargo-zigbuild clippy (${cargoFeatures}) for ${target} ==="
        ${runBin} clippy --offline \
          --target ${target} \
          --workspace --all-targets \
          ${cargoFeatures} \
          -- -D warnings
      ''
    else if scoped then
      ''
        set -o pipefail
        echo "=== cargo-zigbuild test (${cargoSelect} ${testFilter}) for ${target} ==="
        ${runBin} test --offline \
          --target ${target} \
          ${cargoSelect} \
          --no-fail-fast \
          ${testFilter} 2>&1 | tee "$TMPDIR/test.log"
        ${lib.optionalString (assertMarker != "") ''
          grep -qF ${lib.escapeShellArg assertMarker} "$TMPDIR/test.log" || {
            echo "ASSERT FAILED: success marker ${lib.escapeShellArg assertMarker} absent — a filter that matched nothing (0 passed) or a failure" >&2
            exit 1
          }
        ''}
        ${lib.concatMapStringsSep "\n" (m: ''
          grep -qF ${lib.escapeShellArg m} "$TMPDIR/test.log" || {
            echo "ASSERT FAILED: grouped success marker ${lib.escapeShellArg m} absent — a sub-gate in this group was skipped or failed" >&2
            exit 1
          }
        '') assertMarkers}
        ${lib.optionalString (mutations != [ ]) ''
          # Mutation "has-teeth" guard (#503): each mutation MUST make the gate FAIL. A PASS under
          # mutation = a hollow gate (the property isn't enforced) → fail the check. Re-runs the
          # SAME scoped test with ${mutationEnv}=<mut> set.
          for mut in ${lib.concatStringsSep " " mutations}; do
            echo "=== mutation guard: ${mutationEnv}=$mut (must FAIL the gate) ==="
            if ${mutationEnv}="$mut" ${runBin} test --offline --target ${target} ${cargoSelect} ${testFilter} > "$TMPDIR/mut-$mut.log" 2>&1; then
              echo "HOLLOW GATE: ${cargoSelect} passed under mutation '$mut' — the security property is NOT actually enforced" >&2
              exit 1
            fi
            echo "mutation verified: '$mut' fails the gate as expected"
          done
        ''}
        ${lib.concatStringsSep "\n" (
          lib.imap0 (
            i: e:
            let
              filt = if e.filter or null != null then e.filter else testFilter;
              expect = e.expect or "fail";
              logf = "\"$TMPDIR/mutfull-${toString i}.log\"";
              run = "env ${e.env}=${lib.escapeShellArg e.val} ${runBin} test --offline --target ${target} ${cargoSelect} ${filt}";
            in
            if expect == "pass" then
              ''
                echo "=== positive mutation: ${e.env}=${e.val} (must PASS + print the marker) ==="
                if ! ${run} > ${logf} 2>&1; then
                  echo "POSITIVE MUTATION FAILED TO RUN: ${cargoSelect} did not pass under ${e.env}=${e.val} (it should still PASS, just flip behavior)" >&2
                  cat ${logf} >&2
                  exit 1
                fi
                grep -qF ${lib.escapeShellArg (e.marker or "")} ${logf} || {
                  echo "HOLLOW GATE: positive mutation ${e.env}=${e.val} did not print its marker ${
                    lib.escapeShellArg (e.marker or "")
                  } — the structural claim is unproven" >&2
                  exit 1
                }
                echo "positive mutation verified: ${e.env}=${e.val} flips behavior and prints its marker"
              ''
            else
              ''
                echo "=== mutation guard: ${e.env}=${e.val} (must FAIL the gate) ==="
                if ${run} > ${logf} 2>&1; then
                  echo "HOLLOW GATE: ${cargoSelect} passed under mutation ${e.env}=${e.val} — the security property is NOT actually enforced" >&2
                  exit 1
                fi
                echo "mutation verified: ${e.env}=${e.val} fails the gate as expected"
              ''
          ) mutationsFull
        )}
        ${lib.optionalString (testCountFloor != null) ''
          # Anti-silent-drop tripwire (mirrors ci.yml's test-count-baseline). `-- --list`
          # re-enumerates the already-built test binaries (no recompile); count the SAME way
          # the hosted lane does. A shrink below the floor fails the gate rather than passing.
          live=$(${runBin} test --offline --target ${target} ${cargoSelect} -- --list 2>/dev/null | grep -cE ': test$')
          echo "=== test-count tripwire: live=$live floor=${toString testCountFloor} ==="
          if [ "$live" -lt ${toString testCountFloor} ]; then
            echo "SILENT-DROP TRIPWIRE FIRED: live test count $live < floor ${toString testCountFloor} — a feature-gate / #[cfg] mistake may have dropped a whole test module. If the drop is intentional, lower the floor deliberately." >&2
            exit 1
          fi
        ''}
      ''
    else
      ''
        echo "=== cargo-zigbuild test (${cargoFeatures}) for ${target} ==="
        ${runBin} test --offline \
          --target ${target} \
          --workspace ${lib.optionalString libOnly "--lib"} ${excludePackages} \
          ${cargoFeatures} \
          --no-fail-fast ${
            lib.optionalString (skipTests != "")
              "-- ${lib.concatMapStringsSep " " (t: "--skip ${t}") (lib.splitString " " skipTests)}"
          }
      '';
  resultMarker =
    if operation == "test" then
      "tests passed for ${target}"
    else
      "clippy clean for ${target} (${cargoFeatures})";
in
craneLib.mkCargoDerivation (
  commonArgs
  // {
    inherit cargoArtifacts;
    pnameSuffix = if scoped then "-run" else "-${operation}";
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
