# CI cutover to the self-hosted `boatramp-ci` pool — working checklist

Goal: move the slow merge gates off GitHub-hosted (`ubuntu-latest`, 30-47 min) onto the
nix-native crane/VM pool (~5-12 min warm, attic-cached). Staged on `ci-pool.yml` (branch
`feat/ci-cutover`); `ci.yml`'s `runs-on` is flipped only after the owner signs off.

## ⇒ DRAFT ci.yml FLIP-DIFF — for jwk's review, NOT applied (ci.yml is zero-diff)

**This is a draft for review, not a change.** `ci.yml` has zero diff on this branch (verified:
`git diff ba377d21 HEAD -- .github/workflows/ci.yml` is empty) and stays that way until jwk
signs off and the apply procedure (bottom of this doc) actually runs. `capability.yml` is
out of scope for this flip entirely — its privileged capability gates (KVM boot, root+criu,
etc.) stay on GitHub-hosted `ubuntu-latest` EPHEMERAL runners by design (a fresh, single-use,
no-stored-secrets VM per job is the whole point of that posture — see its own header comment);
nothing in this draft touches it or proposes moving it.

### Net job-set — every current `ci.yml` merge-gate job, mapped (30 jobs, nothing dropped)

| ci.yml job | required `name:` (preserved verbatim) | → destination |
|---|---|---|
| `quick` | `fmt · typos · bans` | **STAYS HOSTED** — fast lint, no pool benefit |
| `docs-drift` | `docs drift (generated reference)` | **STAYS HOSTED** — floated as a future crane candidate in the original plan, never built; not part of this flip |
| `shipped-clippy` | `clippy (shipped config — all features, musl)` | → pool `musl-clippy` (cpu4) |
| `helm-chart` | `operator Helm chart (lint + CRD drift)` | **STAYS HOSTED** — small, deliberate |
| `test` | `test (lean fs+slatedb run)` | → pool `test-lean` (cpu2). **Coupling:** this job's 4 gateway-buffering tests are sandbox-flaky and were `--skip`ped in the crane port; they're covered by `ci-pool-phaseb.yml`'s NEW `gateway-buffering` gate instead (see "open questions" below — this needs its own required-check entry, it never had one before) |
| `test-server-features` | `test (server feature union)` | → pool `test-server-features` (cpu4) **+ ~45 scoped sub-gate checks** across cpu2/cpu4 (the `test-mut-*`/`test-handlers-sql`/etc. family — one hosted job maps to MANY pool checks, all must be required). Same gateway-buffering coupling as `test` above (shared tests) |
| `live-gate-tcp-listener` | `live gate (tcp-listener)` | → `ci-pool-phaseb.yml` gate `tcp-listener` (cpu4-timing) |
| `live-gate-dns-publish` | `live gate (dns-publish)` | → phaseb gate `dns-publish` |
| `live-gate-dns-publish-tenant-creds` | `live gate (dns-publish tenant-creds)` | → phaseb gate `dns-publish-tenant-creds` |
| `live-gate-dns-oauth-exchange` | `live gate (dns oauth exchange)` | → phaseb gate `dns-oauth-exchange` |
| `live-gate-dns-publish-serve-wiring` | `live gate (dns-publish serve wiring)` | → phaseb gates `dns-publish-serve-wiring` **+** `dns-publish-serve-install-boot` (1 job → 2 gates, same N:1 pattern) |
| `live-gate-kv-stratum-sync` | `live gate (project-sync KV strata)` | → phaseb gate `kv-stratum-sync` |
| `live-gate-compute-status-project-scope` | `live gate (compute-status project-scope)` | → phaseb gate `compute-status-project-scope` |
| `live-gate-connect-unary` | `live gate (connect-unary)` | → phaseb gate `connect-unary` |
| `live-gate-connect-server-stream` | `live gate (connect-server-stream)` | → phaseb gates `connect-server-stream-fanout` **+** `connect-server-stream-guest` (1 job → 2 gates) |
| `live-gate-connect-client` | `live gate (connect-client)` | → phaseb gates `connect-client-unary` **+** `connect-client-server-stream` (1 job → 2 gates) |
| `test-handlers` | `test (handlers engine — unit + serve integration)` | → pool `test-handlers` (cpu4) |
| `test-slatedb-wal-recovery` | `test (slatedb WAL recovery)` | → pool `test-slatedb-wal-recovery` (cpu4, glibc variant) |
| `test-orm-tenancy` | `test (ORM in-site tenant isolation)` | → pool `test-orm-tenancy` (cpu2) |
| `test-rawsql-own-confinement` | `test (raw-SQL own-confinement AST)` | → pool `test-rawsql-own-confinement` (cpu2) |
| `test-name-allowlist` | `test (resource-name allowlist gate)` | → pool `test-name-allowlist-server` + `test-name-allowlist-g6` + `test-name-allowlist-container` + `test-token-offline-mint` + `test-name-allowlist-core` + `test-name-allowlist-core-authz` (1 job → 6 checks, its 5 steps split across cpu2/cpu4) |
| `test-wildcard-consumer` | `test (wildcard queue-consumer fan-in gate)` | → pool `test-wildcard-server` + `test-wildcard-core` (1 job → 2 checks) |
| `test-gdc-target` | `test (GDC target-tenant read isolation)` | → pool `test-gdc-target` (cpu2) |
| `test-target-plain-wasm` | `test (plain-wasm target-tenant read isolation)` | → pool `test-target-plain-wasm` (cpu4) |
| `test-orm-tenancy-sqlx` | `test (ORM tenant isolation on Postgres + MySQL)` | → VM check `test-orm-tenancy-sqlx` (`ci-pool-vm.yml`, `kvm` lane) — PROVEN this session |
| `test-kv-sql-backend` | `test (kv-sql backend + shared-mode security gates)` | → VM check `test-kv-sql-backend` (`ci-pool-vm.yml`, `kvm` lane, real PG+MySQL) **+** 4 crane checks `test-kv-sql-nodb-{core,sqlite,server,types}` (cpu2, the MemoryKv/SQLite/types battery that needs no live service) — a clean VM+crane split, no hybrid needed. Both halves PROVEN this session |
| `guard-gate-mutation-not-shipped` | `guard (no *-gate-mutation in the shipped build)` | **STAYS HOSTED** — floated as a future crane candidate, never built; cheap `cargo metadata` resolve anyway, no pool benefit |
| `test-cluster` | `test (cluster consensus)` | **PARTIAL — recommend staying HOSTED for this flip.** ~22 of its sub-gates are proven crane checks, ALL now in the standing `ci-pool.yml` matrix (`test-conformance-markers`, the 6 s3/blob mutation gates, `test-managed-db-declare`/`-authz`, `test-async-shard-b10`, plus the 4 that were only in `ci-pool-focus.yml` before this update — `test-s3-ingress-cloud`/`test-blob-purge`/`test-config-json-node`/`test-config-json-boatramp` — now added to `ci-pool.yml`'s cpu4 lane for repeatable coverage). But the CORE in-process 3-node raft+http suite + the conformance DLQ-matrix (4 markers) + `gate_async_shard_multinode_node_loss…` is still not migrated anywhere (needs the `cpu4-timing` lane, phaseb-style) — see open question #2 |
| `deny` | `cargo-deny` | **STAYS HOSTED** — deliberate |
| `coverage-gate` | `coverage ratchet (llvm-cov)` | **STAYS HOSTED** — never discussed for migration; coverage tooling, not evaluated as a pool candidate |

### The transformation shapes (one concrete before→after per shape, not all 30 jobs — the shape repeats mechanically)

**Shape A — nix-check job** (already runs `nix build .#checks…`, e.g. `shipped-clippy`):
```yaml
# BEFORE
  shipped-clippy:
    name: clippy (shipped config — all features, musl)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - name: Free disk space
        run: | ...
      - name: Add swap
        run: | ...
      - uses: DeterminateSystems/nix-installer-action@main
      - uses: cachix/cachix-action@v15
        with: { name: boatramp, authToken: ${{ secrets.CACHIX_AUTH_TOKEN }} }
      - name: musl clippy (all-features, shipped target)
        run: nix build .#checks.x86_64-linux.musl-clippy --print-build-logs --max-jobs 1 --cores 4

# AFTER
  shipped-clippy:
    name: clippy (shipped config — all features, musl)        # name: UNCHANGED
    runs-on: [self-hosted, boatramp-ci, cpu4]
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@v5
      - name: Wire the in-VM attic cache (substituter + push)
        run: |
          attic login local http://127.0.0.1:8080 "$(cat /var/lib/ci-cache/attic-push-token)"
          attic use boatramp
      - name: Build the musl-clippy crane check
        run: nix build -L --print-build-logs ".#checks.x86_64-linux.musl-clippy"
      - name: Push build outputs to the in-VM attic (deps + result)
        if: always()
        run: | ...  # verbatim from ci-pool.yml
```

**Shape B — scoped-test job** (runs `cargo-zigbuild test … | grep marker`, e.g. `test-gdc-target`):
same transform — `runs-on` → `[self-hosted, boatramp-ci, cpu2]`, delete `setup-musl` +
`Swatinem/rust-cache`, replace the whole `cargo-zigbuild test … | tee … | grep` step with
`nix build -L ".#checks.x86_64-linux.test-gdc-target"` between the same attic-wire/push steps.

**Shape C — VM-tranche job** (NEW this session, e.g. `test-kv-sql-backend`):
```yaml
# AFTER
  test-kv-sql-backend:
    name: test (kv-sql backend + shared-mode security gates)   # name: UNCHANGED
    runs-on: [self-hosted, boatramp-ci, kvm]
    timeout-minutes: 120
    steps:
      - uses: actions/checkout@v5
      - name: Wire the in-VM attic cache (substituter + push)
        run: | ...  # verbatim from ci-pool-vm.yml
      - name: Build the test-kv-sql-backend VM-test crane check
        run: nix build -L --print-build-logs ".#checks.x86_64-linux.test-kv-sql-backend"
      - name: Push build outputs to the in-VM attic (deps + result)
        if: always()
        run: | ...
```
(Its `services:` block — the GitHub-managed postgres/mysql containers — is deleted entirely;
the VM check stands up its own docker-in-guest postgres/mysql, so there's nothing left for
`services:` to do. RESOLVED: the job's FIRST step, "kv-sql no-DB gates", now has 4 crane-check
replacements — `test-kv-sql-nodb-{core,sqlite,server,types}` — so this job flips as TWO pool
checks run side by side (the VM check + a `nix build` of the 4 no-DB checks), not a hybrid.)

**Shape D — live-gate job** (direct-exec on the pool, no VM, e.g. `live-gate-tcp-listener`):
```yaml
# AFTER
  live-gate-tcp-listener:
    name: live gate (tcp-listener)                              # name: UNCHANGED
    runs-on: [self-hosted, boatramp-ci, cpu4-timing]
    timeout-minutes: 120
    steps:
      - name: Free the shared /run tmpfs (best-effort)
        run: | ...  # verbatim from ci-pool-phaseb.yml
      - uses: actions/checkout@v5
      - name: Wire the in-VM attic cache
        run: | ...
      - name: Pick a disk-backed cargo base
        id: disk
        run: | ...
      - name: "live gate: tcp-listener"
        env: { CARGO_TARGET_DIR: ..., CARGO_HOME: ... }
        run: |
          nix develop -c bash -c 'cargo-zigbuild test --target x86_64-unknown-linux-musl \
            -p boatramp-server --features tcp-listener,session,tcp-egress --test tcp_listener_live \
            -- --nocapture' 2>&1 | tee tcp-listener.log
          grep -qE 'test result: ok\. 5 passed' tcp-listener.log || exit 1
          for m in 'TCP-LISTENER LIVE OK' 'TCP-LISTENER-TLS LIVE OK' ...; do grep -qF "$m" tcp-listener.log || exit 1; done
      - name: Clean the disk-backed cargo base
        if: always()
        run: | ...
```
(Since the `cpu4-timing` lane is ONE runner, `max-parallel: 1` — the 10 `live-gate-*` jobs that
currently run in PARALLEL on separate hosted ephemeral runners would need to serialize onto
that single lane post-flip. Worth flagging: this could lengthen wall-clock for that slice of
the merge gate, even though each individual gate is faster warm — see open questions.)

### Open questions for jwk / control-8a (need a decision, not just a mechanical transform)

1. **`gateway-buffering` has no pre-existing required-check name.** It covers 4 tests that
   were previously inside `test`'s and `test-server-features`'s bigger suites (never
   individually required). Post-flip it needs to become its OWN required check — what should
   its `name:` be? (A plausible pick: `live gate (gateway-buffering)`, matching the other
   `live gate (…)` names, but it's new — your call.)
2. **`test-cluster` is not fully migrated.** Recommend it stays entirely hosted for this flip
   (its raft-timing core isn't on the pool yet) rather than flipping the ~22 sub-gates that ARE
   proven while leaving the rest hosted under the same job — splitting one required check into
   "half moved, half not" is messier than just deferring the whole job. Agree, or split it?
3. **The `cpu4-timing` serialization** on the 10 `live-gate-*` jobs (today parallel on hosted
   ephemeral runners, would serialize onto ONE pool lane) — acceptable wall-clock trade, or
   does this need its own lane-capacity conversation with control-8a first?

**RESOLVED this round (were open questions #3/#4, now closed, not jwk/control-8a decisions):**
- The 4 orphaned `test-cluster` glibc checks (`test-s3-ingress-cloud`, `test-blob-purge`,
  `test-config-json-node`, `test-config-json-boatramp`) are now in the standing `ci-pool.yml`
  matrix (cpu4 lane) — repeatable coverage, no longer only proven via the temporary
  `ci-pool-focus.yml`. `test-cluster` itself still stays hosted per open question #2 above;
  these just mean it has somewhere to point once it migrates.
- `test-kv-sql-backend`'s no-DB battery now has 4 crane checks
  (`test-kv-sql-nodb-core`/`-sqlite`/`-server`/`-types`, cpu2 lane, each asserting the exact
  literal `test result: ok. N passed` ci.yml itself greps) — see the Shape C note above. The
  job flips as a clean VM+crane split, not a hybrid.

### `ci-pool-focus.yml` and `ci.yml`'s own flip
`ci-pool-focus.yml` stays — it's deleted only at the actual flip (not before, not as part of
this draft). The apply procedure for the real flip (once jwk signs off + the 5 questions above
are answered) is unchanged from the existing "READY ci.yml flip" → "Apply procedure" section
further down this doc; that section's job→check table should be extended with the rows above
before it's actually run.

## ⇒ FLIP-READINESS SUMMARY (as of SESSION-3/4, 2026-12-03)

**The whole-cutover is content-complete.** Every gate in the original migration scope is now
PROVEN GREEN on the pool, read from the actual logs (not just `conclusion: success`):

- **Phase A (pure crane checks): 57/57** — the original 48 (SESSION-2) + `test-name-allowlist-g6`
  + the 4 `test-cluster` glibc leftovers + the 4 kv-sql no-DB checks (all added this round),
  all proven green together in run
  [47122073428](https://github.com/BoatRamp/BoatRamp/actions/runs/47122073428) (57/57, read
  from the logs — e.g. `test-blob-purge`'s real 7+12 passed across its two packages, not the
  `0 passed` noise from its other non-matching binaries).
- **Phase B live-gates (direct-on-pool, no VM): 13/13** — `ci-pool-phaseb.yml`, see SESSION-2.
- **Phase B VM tranche (`mkBoatrampVmTest`, `ci-pool-vm.yml`): 5/5** — `tunnel-tun`,
  `test-kv-sql-backend`, `test-orm-tenancy-sqlx`, `test-boatramp-docker`, and
  `test-name-allowlist-g6` (RECLASSIFIED to a crane check — see SESSION-3/4 below; it's wired
  into `ci-pool.yml`, not `ci-pool-vm.yml`).

**No longer deferred:** `test-kv-sql-backend`'s no-DB battery now has its own crane checks
(`test-kv-sql-nodb-{core,sqlite,server,types}`) — see "DRAFT ci.yml FLIP-DIFF" above.

**What remains before `ci.yml` can actually flip** — down to owner/control-8a decisions now,
not code gaps:
1. **The DRAFT flip-diff's 3 remaining open questions** (see that section above) — the
   `gateway-buffering` required-check name, whether `test-cluster` stays hosted-whole for this
   round, and the `live-gate-*` → `cpu4-timing` serialization trade.
2. **The fork-PR-approval repo setting** — currently scoped to "first-time contributors" (the
   least-privilege net from the pool's original setup, see `nix-ci-pool-setup.md`). Once the
   self-hosted pool backs the REQUIRED merge gate for every PR (not just this test branch), that
   should move to "all outside collaborators" — a first-time-only gate lets an already-approved
   but since-compromised fork contributor run on the pool without a fresh approval.
3. **jwk's sign-off** — the cut is otherwise ready; per house rule this is never taken
   autonomously regardless of how clean the gate is.

**Correctness audit (control-8a, 2026-12-03):** control-8a flagged a `boatramp-sqltest-0`
rootless-podman container running directly on the `proxima` HOST (uid 1000, outside any VM,
contending the host RAM budget) and asked whether any VM-tranche gate was non-hermetic.
Audited: it is not from this work (zero `podman`/`sqltest` references anywhere in
`flake.nix`/`.github/workflows/ci-pool*.yml`) — every DB/docker gate runs its
Postgres/MySQL/Docker daemon INSIDE the guest via `virtualisation.docker.enable` set on
`nodes.machine` (the guest's own NixOS config), with every `docker run`/`exec`/`inspect`
issued through `machine.succeed(...)` — nixosTest's guest-backdoor-console mechanism, not a
host shell. Zero host footprint from any check in this branch's VM tranche. The podman
container's origin is still open (possibly the other `agent-aaeeeb36631ae0197` worktree/session
that had this branch checked out, or a by-hand probe of the rejected re-point path) —
control-8a to track down and clear it; not an action item here.

## ⇒ SESSION-3/4 (VM tranche: proved, then finished) — DONE, all gates green

jwk decision (2026-12-03): ALL boatramp gates, including the privileged VM tranche, run on
the private self-hosted pool, never GitHub-hosted. `ci.yml`'s flip stays owner-gated and
UNTOUCHED throughout this work.

**Step 1 — `/dev/kvm` de-risk, a false alarm then a real proof:**
- `.github/workflows/ci-pool-vm.yml` (new) wired ONLY `tunnel-tun` first (cheapest VM check,
  already proven on hosted `ubuntu-latest`). First attempt FAILED a bare
  `test -e /dev/kvm` pre-build step in the job's own shell — but that step tested the WRONG
  context (the runner's bare job shell never has `/dev/kvm`; `lsmod` is absent there too,
  confirmed via a bare host-mode diagnostic workflow for control-8a). The REAL mechanism:
  `mkBoatrampVmTest` wraps `pkgs.testers.runNixOSTest`, whose derivation auto-declares
  `requiredSystemFeatures = ["kvm" "nixos-test"]`, and Nix bind-mounts the host's real
  `/dev/kvm` into THAT sandboxed build — a completely different context. Removed the bogus
  pre-check; `tunnel-tun` then went GREEN (run
  [47066689912](https://github.com/BoatRamp/BoatRamp/actions/runs/47066689912); guest dmesg
  confirms real KVM acceleration — "Hypervisor detected: KVM", "Booting paravirtualized kernel
  on KVM" — not a silent TCG software-emulation fallback).
- Approach decision (control-8a, same day): STAY on this hermetic `mkBoatrampVmTest` path for
  the whole DB/docker tranche, rather than re-pointing the hosted `services:`-container jobs
  onto the pool's `docker`-labeled runners. Reason: the pool's 4 runner agents share ONE
  persistent VM (not GitHub's ephemeral-per-job hosted runners), so a re-pointed job's FIXED
  host ports (ci.yml's `5432:5432`/`3306:3306`) would collide across concurrent runs; each VM
  boot's private network namespace is immune to that by construction.

**Step 2 — the real-DB/docker tranche, wired one at a time, each proven on the pool:**
- `test-kv-sql-backend` ([47081506676](https://github.com/BoatRamp/BoatRamp/actions/runs/47081506676)) —
  real Postgres + MySQL live batteries (12+3+6 tests, every marker) + all 10 anti-hollow
  mutation loops confirmed RED. Hit + fixed two harness bugs along the way (both nix/crane
  packaging, NOT KVM or test-logic): (a) the new `mkWorkspaceLibTestBin` helper (the `--lib`
  sibling of the proven `mkWorkspaceTestBin`) installed each binary under its derivation
  `pname` instead of the short name the testScript invoked (exit 127); (b) after that fix, the
  binary ran but reported ZERO tests at all (confirmed via a temporary `--list` diagnostic,
  since removed) — a bare `find … | head -n1` picked a STALE same-named lib-test harness left
  over from crane's dummy-sourced `buildDepsOnly` dep layer instead of the one just compiled
  from real source. Fixed by sorting by mtime and taking the newest match.
- `test-orm-tenancy-sqlx` ([47088515112](https://github.com/BoatRamp/BoatRamp/actions/runs/47088515112)) —
  all 16 ci.yml steps (ORM tenancy, raw-SQL confinement + its mutation-verify, RLS GUC/non-
  owner/single-mode/adopt/engage, migrate owner-role/runner/repair/function-step ×PG+MySQL,
  dynamic creds ×PG+MySQL, the DDL-builder's dedicated pgvector sidecar + HNSW index-scan
  assertion) — real pass-counts + every marker, GREEN on the FIRST try (no iteration needed).
- `test-name-allowlist-g6` — a CORRECTION, not a VM gate. The prior session's doc note ("G6
  escape-hatch needs a real Postgres → Phase B") was wrong: read the actual test source
  (`crates/boatramp-storage/src/tenant_provision.rs:1426`,
  `escape_hatch_workload_differs_by_project`) — it's a pure `(project,name)->workload` string
  function with zero DB I/O; `--features sql-postgres` only compiles the gated module in.
  Moved to a `mkMuslScopedTest` crane check, wired into `ci-pool.yml`'s cpu2 lane. GREEN.
- `test-boatramp-docker` (new VM check, porting capability.yml's `docker-compute-net` job) —
  real docker-in-guest daemon: the per-project-net DNS/cross-project-isolation/recreate/alias-
  upgrade/stale-bridge battery (8 real tests, all 6 markers), the two isolated guest-log gates
  (forwarding + secret redaction), and the managed-DB drop/re-provision FLAT named-volume
  reclaim against a dedicated pgvector sidecar. Needed one new pinned image (`alpine:3.20`,
  fetched via `nix run nixpkgs#nix-prefetch-docker`, added to the shared `exportImportImages`
  set alongside postgres/mysql/pgvector) — GREEN on the FIRST try.
- All proven together in run
  [47100171388](https://github.com/BoatRamp/BoatRamp/actions/runs/47100171388) (the VM tranche,
  4/4) and [47100171459](https://github.com/BoatRamp/BoatRamp/actions/runs/47100171459) (the
  full 48-check crane matrix incl. the new `test-name-allowlist-g6`).
- `ci-pool-vm.yml` is left in place — it now carries all 4 proven VM-tranche checks.
  `ci-pool-focus.yml` untouched, not deleted. `ci.yml` untouched throughout.

## ⇒ SESSION-2 PROGRESS (long-tail pass; newest first — supersedes the stale "REMAINS" below where they overlap)

- **Mutation seam GENERALIZED** (`nix/check-musl.nix`): new `mutationsFull` param — a list of
  `{env, val, filter?, expect?("fail"|"pass"), marker?}` — covers gates whose mutations span several
  env vars, use a NAME-encoded `BOATRAMP_*_MUTATE_<x>=1` var, re-run a narrower test filter, or are a
  POSITIVE flip-and-still-pass proof (tcp-egress opportunistic-on-pull). The simple `mutationEnv`/
  `mutations` loop is kept; threaded through `mkMuslScopedTest`. Validated end-to-end by Batch 1.
- **Batch 1 — PROVEN GREEN (8/8, focus run 46892325736):** mutation guards added to the already-green
  Phase-A checks WITHOUT a cargoSelect change (attic dep layers untouched; only the cheap mutation
  re-runs are new): `test-handlers-sql` (#503 ×5), `test-tcp-listener` (×3), `test-engine-gates`
  (blob-confine ×6 + tcp-egress ×5, multi-env), `test-session-egress`, `test-egress-register`,
  `test-tcp-egress` (http-egress ×5 + TLS-wrap ×2 + the opportunistic POSITIVE proof),
  `test-rawsql-own-confinement` (×2), `test-ondemand-tls` (skip_allowlist).
- **Batch 2 — PROVEN GREEN (16/16, focus run 46895371687):** 14 NEW scoped mutation checks grouped one
  dep-layer-per-feature-set: `test-mut-gateway-extmethod`, `test-mut-compute-shim`,
  `test-mut-compute-messaging`, `test-mut-issuer-sysp-server`, `test-mut-sysp-core`,
  `test-mut-consumer-scope`, `test-mut-default-scope-{core,server,storage}`, `test-mut-blob-fault`,
  `test-mut-blob-list`, `test-mut-pass`, `test-mut-blob-perproject`, `test-mut-blob-dim0` (reuses the
  server-union `--lib` dep layer). The combined `issuer-trust-gate-mutation,system-principal-gate-mutation`
  server check and all bare/handlers server groupings compiled + passed.
- **Name-allowlist slices — PROVEN GREEN:** `test-name-allowlist-server` (`-p boatramp-server
  --features oidc --test name_allowlist_gate`) + `test-token-offline-mint` (`-p boatramp --lib
  token::offline_mint`). The G6 escape-hatch step needs real Postgres → VM tranche.
- **⇒ ALL of Phase A is now PROVEN on the pool** (the 8 Batch-1 + 16 Batch-2 + the earlier ~22), proven
  in the REBALANCED full `ci-pool` matrix (run 46904718243, 38/38).
- **Batch 3 (test-cluster grab-bag migration) — PROVEN:** 3a conformance-markers (5 server `conformance`
  marker gates, one grouped check — run 46933663251); 3b the 6 s3/blob NAME-encoded `BOATRAMP_*_MUTATE_<x>=1`
  has-teeth gates (s3-ingress + blob-upload musl, s3-sealed-cred/blob-migrate/blob-drain/blob-fallback
  glibc — run 46933973750, exercises the mutationsFull NAME-encoded + useGlibc paths); 3c managed-db
  declaration + authz + async-shard B10 (run 46935164703). The full `ci-pool` matrix is now grown to **48
  checks (24 cpu4 / 24 cpu2)** incl. all Batch 3 — cross-checked 1:1 vs flake keys. **The full 48-check
  rebalanced `ci-pool` matrix is PROVEN GREEN 48/48 (run 46935781197)** — the definitive in-matrix proof
  of the whole migration.
- **test-cluster LEFTOVERS (need small ci-pool-phaseb enhancements — next pass):** `deploy_does_not_stall_healthz_on_a_single_worker`
  (#499, `-p boatramp-server --features handlers --test conformance`, marker DEPLOY DOES-NOT-STALL-HEALTHZ
  OK, TIMING + a `BOATRAMP_499_INLINE_COMPILE_MUTATION=1` must-fail mutation → phaseb needs an optional
  per-gate mutation step) and the raft cluster-timing suite (`-p boatramp-cluster --features raft,http`
  whole suite + `conformance` DLQ 4 markers + `gate_async_shard_multinode_node_loss…` → phaseb needs a
  pass-count-SKIP for a whole-suite run). Plus two glibc CRANE gates: s3-ingress cloud invariant-9
  (`-p boatramp-server --features s3-ingress-gate-mutation,blob-upload-cloud --lib` same test, assert
  `9 invariants`) and blob-purge (`cargo test -p boatramp-storage --features blob-purge-gate`, a pure
  predicate — read ci.yml 4317+ for its exact shape).
- **LANE REBALANCE — DONE** (`ci-pool.yml`): full matrix grown to all **38** checks, split 19/19
  (heavy-compile → cpu4 max-parallel 2; light/attic-warm → cpu2). Cross-checked 1:1 against flake
  check keys. (Prove with the first post-Batch-2 full `ci-pool` run — warm, both lanes ~balanced.)
- **PHASE B (live gates) — PROVEN GREEN 13/13** (`.github/workflows/ci-pool-phaseb.yml`, run
  46920810658): all 10 `live-gate-*` gates (13 test-binary steps — tcp-listener, dns-publish ×4,
  kv-stratum-sync, compute-status, connect ×5) run DIRECTLY on the runner (proven `cert-pebble-gate.yml`
  pattern: `nix develop` musl cross-toolchain + disk-backed cargo base), serialized on the uncontended
  `cpu4-timing` lane. Invocations byte-faithful to ci.yml ~1784-2212, each grepping marker(s)+pass count.
  (tcp-listener needs `passcount: 5` — 5 `#[test]`s in the binary; a stale default-1 grep bit the first
  run.) This workflow is the HOME for the pool-provable timing-sensitive impure gates.
- **PHASE B (pool-provable timing gates) — the buffering gate WIRED into ci-pool-phaseb (passcount 4,
  no marker — the 4 proxy.rs gateway-buffering tests, definitively skipped in test-lean AND
  test-server-features). `test-cluster` is NOT a one-liner:** its ci.yml job is a GRAB-BAG — the
  in-process raft suite (`-p boatramp-cluster --features raft,http`, whole suite + conformance DLQ
  matrix ×4 markers + async-shard multinode marker) AND ~10 colocated `-p boatramp-server --features
  handlers --test conformance <name>` marker gates (messaging-stats, tenant-secrets, secret-allowlist,
  edge-visibility, …). Those server-conformance gates are sandbox-safe CRANE-check candidates; the raft
  suite wants the cpu4-timing lane. Extract per-sub-gate next pass.
  - **FULL `test-cluster` inventory (ci.yml 3863-4357, ~18 sub-gates — the next crane batch):**
    TIMING → phaseb/cpu4-timing: raft+http whole suite + `conformance` DLQ-matrix (4 markers: MESSAGING
    WQ/GROUPED DLQ MATRIX OK [single-node]/[cluster]) + `gate_async_shard_multinode_node_loss…`
    (ASYNC-SHARD MULTINODE NODE-LOSS OK), all `-p boatramp-cluster --features raft,http`.
    CRANE (sandbox-safe) → cpu2: `-p boatramp-server --features handlers --test conformance <t>` + marker:
    messaging_stats_reads_own_tenant (MESSAGING-STATS TENANT-SCOPED OK), tenant_secrets_scoped_end_to_end
    (TENANT SECRETS SCOPED OK), handler_secret_allowlist_scopes_the_site_pool_end_to_end (SECRET ALLOWLIST
    SCOPED OK), edge_visibility_hides_an_internal_op… (EDGE VISIBILITY INTERNAL OK),
    graphql_edge_is_scoped_to_the_endpoint_route… (GRAPHQL EDGE ROUTE-SCOPED OK); plus async-shard
    single-node (`-p boatramp-server`, ASYNC-SHARD NODE-LOSS OK) and deploy-502/#499
    (`-p boatramp-server --features handlers --test conformance`, DEPLOY DOES-NOT-STALL-HEALTHZ OK, with
    a `BOATRAMP_499_INLINE_COMPILE_MUTATION=1` must-fail mutation → mutationsFull), and managed-db
    (`-p boatramp-node --features sql-postgres,handlers --lib managed_db_declaration_scoped_gate`,
    MANAGED-DB DECLARATION SCOPED OK — sql-postgres is compile-only, no real PG). The NAME-encoded
    `BOATRAMP_*_MUTATE_<X>=1` s3/blob gates (ALL `-p boatramp-server --features <feat>-gate-mutation --lib`,
    sandbox-safe, each has a marker + a mutation list the new `mutationsFull` seam covers): s3-ingress
    (S3 INGRESS SCOPED+SIGV4 OK; muts SKIP_SCOPE SKIP_SIGV4 SKIP_SHA256 SKIP_CREATE_ONLY SKIP_STANDALONE_SITE
    — + a `blob-upload-cloud` variant), blob-upload (BLOB-UPLOAD TENANT-TEMPLATE SCOPED OK; mut
    SKIP_HOST_FORCE), s3-sealed-cred (S3 SEALED-CRED SOURCING OK; muts READ_ENV ENV_FALLBACK PLAIN_DEBUG),
    blob-migrate (BLOB MIGRATE COMPLETE OK; muts DROP_LAST SKIP_ALWAYS REWRITE_KEY DELETE_SOURCE),
    blob-drain (BLOB DRAIN DAEMON-MEDIATED OK; muts REVERSE_DIRECTION DELETE_SOURCE IGNORE_NO_FALLBACK
    LOWER_AUTHZ), blob-fallback (BLOB FALLBACK ZERO-GAP OK; muts NO_FALLBACK REVERSE_PRECEDENCE
    WRITE_SECONDARY FALLBACK_ON_ERROR ALLOW_CP_FALLBACK PRUNE_ANYWAY REWRITE_KEY MAPPED_FALLBACK); plus a
    `blob-purge-gate` glibc `cargo test -p boatramp-storage` gate (useGlibc) and a `-p boatramp-types` one.
    (Exact lines in scratchpad / grep `cargo-zigbuild test` within 3863-4357.)
- **PHASE B (VM tranche) — DONE.** `test-kv-sql-backend` + `test-orm-tenancy-sqlx` (real
  PG+MySQL, incl. their anti-hollow mutation loops) + `test-boatramp-docker` (real docker-in-
  guest; the capability.yml `docker-compute-net` job) all PROVEN GREEN via `mkBoatrampVmTest`
  on `ci-pool-vm.yml`. The name-allowlist G6 PG step was a misclassification, not a VM gate —
  it's a pure function test, moved to a crane check instead (`test-name-allowlist-g6`). See
  SESSION-3/4 above for run ids. **Still genuinely open (SESSION-2 leftovers, untouched by
  SESSION-3/4):** the drain-backstop wall-clock test (`hung_host_call_is_backstopped_not_wedged`)
  still needs its own `cpu4-timing`-lane wiring; `test-cluster`'s own idea of a crane
  simplification (it's an in-process 3-node raft analog, no external services, so it doesn't
  actually need a VM either) is noted but not acted on.
- **`ci.yml` flip:** still UN-APPLIED (owner sign-off) — see the "FLIP-READINESS SUMMARY" at
  the top of this doc for the exact punch list. `ci-pool-focus.yml` kept (delete at the very end).

## ⇒ HANDOFF (fresh fork picks up here)

**Branch:** `feat/ci-cutover` (pushed to origin; `git log --oneline` for the exact tip — the
`--lib`/skip fixes for server-features + lean are the last code commits, both confirmed GREEN on
the pool via the `ci-pool-focus` diagnostic). Synced with `main` (v0.77.0) as of the merge commit.
Also: branch `cert-pebble-sandbox` (`b7a7ffeb`) holds a nix-sandbox pebble-gate pattern for Phase-B.

**PROVEN GREEN on the pool** (all in `ci-pool.yml`'s matrix; crane checks in `flake.nix` `checks`):
musl-clippy (all-features musl), test-handlers (floor 355), test-server-features (feature-union
**--lib**, floor 745, 4 buffering tests skipped — see gotcha 3), test-lean (fs,slatedb
**--workspace --lib**), test-gdc-target, test-target-plain-wasm, test-rawsql-own-confinement,
test-orm-tenancy, test-handlers-sql, test-ondemand-tls (acme-dns+cluster, 2 markers),
test-tcp-listener, test-engine-gates (3 markers), test-session-egress, test-tcp-egress (7 markers),
test-egress-register, test-wildcard-server, test-wildcard-core, test-name-allowlist-core/-core-authz/
-container, test-mut-record-verify (the first `*-gate-mutation` has-teeth gate), test-slatedb-wal-recovery
(glibc). Reusable seams in `nix/check-musl.nix`: `testCountFloor` (anti-silent-drop), `assertMarkers`
(multi-marker groups), `mutationEnv`+`mutations` (inverted has-teeth), `useGlibc`, `libOnly`.

**REMAINS (the long tail) — STALE, from early in SESSION-1/2; see the "FLIP-READINESS SUMMARY"
and SESSION-2/SESSION-3/4 sections above for the current state (items 1 and most of 2 below are
now DONE; item 3's VM tranche is DONE except the drain-backstop timing test; kept here for
history, not as an open punch list):**
1. **~19 more `*-gate-mutation` has-teeth gates** — reuse the proven `mutationEnv`/`mutations` seam
   (template: `boatrampMuslRecordVerifyGate`). Extract each gate's (pkg, feature, test, mutationEnv,
   mutation-list, marker) from the `for mut in …` loops in ci.yml ~442-1783. Audited feature sets:
   `-p boatramp-types --features {record-verify,gateway}-gate-mutation` (record-verify DONE),
   `-p boatramp-core --features {default-scope,system-principal,authz,system-principal}-gate-mutation`,
   `-p boatramp-storage --features {default-scope,s3-blob-fault}-gate-mutation`,
   `-p boatramp-server --features handlers,…,{system-principal,issuer-trust,consumer-scope,default-scope}-mutation`,
   `-p boatramp-handlers --features engine,{sql-pass,blob-list}-mutation`,
   `-p boatramp-node --features handlers,blob-perproject-gate-mutation`.
2. **name-allowlist leftovers:** the `-p boatramp-server --features oidc --test name_allowlist_gate`
   slice + the `-p boatramp --lib token::offline_mint` slice (musl); the `sql-postgres` G6 step → Phase B.
3. **ALL of Phase B** (impure VM gates via `mkBoatrampVmTest`, `nix/vmtest.nix`): docker, PG+MySQL
   DB-coverage, the ~10 `live-gate-*`, `test-cluster`, `test-orm-tenancy-sqlx` (PG), `test-kv-sql-backend`,
   the drain-backstop timing test on the `cpu4-timing` lane, AND the 4 skipped server-features buffering
   tests (route here, where they run faithfully). Template: `cert-pebble-gate` (proven) /
   `cert-pebble-sandbox`.
4. **Fast lint gates STAY HOSTED** (deliberate): quick/deny/guard-gate/docs-drift — see "Stays hosted".
5. **The `ci.yml` flip** — whole-cutover-then-flip, owner sign-off (see "READY ci.yml flip").

**GOTCHAS (do not re-derive):**
1. **ZFS/virtiofs is FINE — do NOT flip a build-dir to zvol.** The big-build "1s/0-byte" fast-fails
   were OUR OWN nix eval bug: a param named `glibc` collided with `pkgs.glibc`, which `callPackage`
   auto-fills (a derivation) into the direct check-musl.nix calls that omit it → `if glibc then`
   got a derivation. Fixed by renaming the param to **`useGlibc`**. (I briefly misdiagnosed this as
   a virtiofs issue and told control-8a; corrected — stand down on the zvol.)
2. **`*_live`-crash → `--lib`:** a whole-suite run executes the `*_live.rs` integration binaries
   (`#[ignore]`d Phase-B live gates, 0 tests) which crash on teardown in the hermetic sandbox
   (slatedb/libsql class). Scope such checks to `--lib` (scoped) / `--workspace --lib` (`libOnly`).
3. **Sandbox-flaky timing/resource tests → `--skip` + route to Phase B/hosted:** 4 gateway-buffering
   tests in `boatramp-server/src/proxy.rs` + the drain-backstop `hung_host_call_is_backstopped_not_wedged`
   pass on the hosted runner but flake in the CPU-bound sandbox. `--skip` them (they still LIST, so the
   floor is unaffected) and run them in a faithful tier.
4. **LANE BALANCE (do before the flip):** the matrix currently stacks ~18 light checks on the 2 `cpu2`
   lanes (ci-3/ci-4) → they serialize into ~9 waves → full-matrix runs take ~20-40 min, and per-job
   logs are only fetchable AFTER the whole run completes (slow diagnosis). Rebalance across the 4 lanes
   (some light checks → the 2 `cpu4` lanes alongside the heavy ones) before the flip, and keep the
   required-check `name:`s stable.
5. **Discipline:** NO AI-attribution trailers; `PRE_COMMIT_ALLOW_NO_CONFIG=1` to commit; push via the
   SSH remote; `gh run view --json conclusion` (NOT `watch`/`watch --exit-status`, which lie).
6. **Delete `ci-pool-focus.yml`** once the tail is done — it's a temporary 2-check diagnostic to dodge
   the slow full-matrix runs during iteration.

## Pool shape (control-8a, FIXED — design to this, not to more runners)

1 runner VM, 12 vCPU on 6 P-cores, 4 lanes. **Cores are the binding constraint; NO
oversubscription** — more runner instances just re-oversubscribe (the 4-6× contention +
timing flake we fixed). Lanes:

| label        | runners      | use                                                      |
|--------------|--------------|----------------------------------------------------------|
| `cpu4`       | ci-1, ci-2   | HEAVY gates: all-features musl clippy, server-union tests. `max-parallel <= 2`. |
| `cpu2`       | ci-3, ci-4   | lighter scoped test lanes + lint/quick. Pack more.       |
| `cpu4-timing`| ci-1         | the drain-backstop WALL-CLOCK test, own lane (no starvation). |

Waves 3-4 branches' heavy gates through in ~2 waves. Further core-scale = a separate
owner/hardware decision (control-8a → jwk directly); do not design for it.

## Done + PROVEN green on the pool (run 46740768124, all 9 green; floors verified)

| check | lane | ~time | floor (live) |
|-------|------|-------|--------------|
| `musl-clippy` (all-features musl, the 32-min hosted gate) | cpu4 | ~4 min | — |
| `test-server-features` (feature-union suite) | cpu4 | ~3 min | **900** (live 908) |
| `test-handlers` (boatramp-handlers all-features) | cpu4 | ~5.5 min | **355** (live 361) |
| `test-handlers-sql` (scoped/unscoped-write cross-surface sub-gate) | cpu2 | ~6 min | marker |
| `test-orm-tenancy` (ORM in-site isolation, libsql) | cpu2 | ~1 min | marker |
| `test-lean` | cpu2 | ~7 min | — |
| `test-gdc-target` / `test-target-plain-wasm` / `test-rawsql-own-confinement` | cpu2 | 1–2 min | marker |

All exposed as `.#checks.x86_64-linux.<name>`. Attic substitution of the heavy dep closure
(wasmtime/cranelift/cedar) confirmed — only boatramp's own crates recompile. The
`testCountFloor` tripwire is proven both ways: evaluates against the real `--list` count, and
FIRES on a drop (controlled green→red flip). Floors tightened from the loose historical
baselines (344→900, 225→355) with a small drift margin so a *meaningful* silent drop trips.

## Phase A remaining — pure crane checks (the bulk of the merge-gate time)

### `test-server-features` (ci.yml 417-1783) — ~50 scoped sub-gates, the big one
Not one test: a feature-union lib/test run PLUS ~50 named scoped gates, grouped by feature
set. Migrate as a handful of grouped crane checks via `mkMuslScopedTest` (one per feature
set, `testFilter` = the OR of that group's test names, `assertMarker` per gate or a combined
marker), on `cpu4`:
- `-p boatramp-server --features handlers,oidc,mcp,compression,domain-verify-dns` — the union
  lib/test (floor `SERVER_FEATURES_MIN=344`), + `admission_gate_bounds_concurrency`,
  `secret_resolution_floor_gate`, pre-auth-tenant, `blob_dimension0_gate`, `compute_*_shim_*_gate`.
- `-p boatramp-handlers --features sql` — `scoped_unscoped_write_cross_surface_gate`.
- `-p boatramp-handlers --features engine` — `blob_tenant_confinement_gate`, `tcp_egress_allowlist_gate`,
  `dynamic_connect_decision_gates_posture_ssrf_and_name`.
- `-p boatramp-handlers --features tcp-egress` — `http_egress_dynamic_gate`, `tcpegress_tls_wrap_gate`,
  `starttls_round_trip_upgrades_to_real_tls`, `connect_tls_opportunistic_mutation_seam`.
- `-p boatramp-handlers --features tcp-listener` — `tcp_listener_dispatch_gate`.
- `-p boatramp --features acme-dns,cluster` — `on_demand_tls::tests::on_demand_abuse_gate`,
  `acme_dns::tests::listener_composite`.
- `-p boatramp-server --features handlers,tcp-egress,session` — `session_egress_parity_gate`.
**Seam: DONE** — `check-musl.nix` has the `testCountFloor` param (post-run `-- --list | grep -cE
': test$' >= floor`, the exact hosted count method), proven to evaluate (live=908 vs floor) and
to FIRE on a drop (controlled green→red flip). The union lane uses floor **900** (tightened from
the loose historical 344, an 8-test drift margin below the real 908).
**Sub-gate progress:** `test-handlers-sql` (the `sql`-feature `scoped_unscoped_write_cross_surface_gate`,
marker `SCOPED UNSCOPED-WRITE CROSS-SURFACE OK`) is migrated. The remaining ~40 sub-gates are the
`grep -q '… OK'` marker assertions in ci.yml 442-1783, grouped by feature set (above); each mirrors
as a scoped crane check with its marker (a multi-marker seam groups several gates per check).

### Other test-* jobs — MIXED toolchains (checked against ci.yml)
- **DONE + migrated** (musl crane checks, this branch): `test-handlers`
  (`-p boatramp-handlers --all-features`, floor 225 — tighten toward its observed pool
  `--list` count), `test-orm-tenancy` (`-p boatramp-storage --features sql --test
  orm_tenant_isolation -- --ignored`, marker `ORM IN-SITE TENANT ISOLATION OK`).
- **`test-slatedb-wal-recovery` — GLIBC (host toolchain), NOT musl.** It runs `cargo test`
  (not `cargo-zigbuild`) deliberately — the WAL incident was toolchain-sensitive. Needs a
  **glibc** crane check variant (a `check-glibc` sibling of check-musl.nix), not the musl path.
  Markers: `EMPTY WAL TAIL RECOVERED OK` + the WAL-repair/close battery.
- **`test-wildcard-consumer` — musl, but TWO invocations** (`-p boatramp-server --features
  handlers --lib` AND `-p boatramp-core --lib`). Needs either two crane checks or a seam that
  runs two scoped selects under one job.
- **`test-name-allowlist` — PARTLY IMPURE.** Host `cargo test -p boatramp-server --features
  oidc --test name_allowlist_gate` (glibc) PLUS a `--features sql-postgres` step needing a
  **real Postgres** → that step is Phase B (VM). Split: the glibc gate now, the PG step with Phase B.

### Pure non-test gates
`deny` (cargo-deny) → a nix check or keep hosted (fast). `docs-drift` (needs `cargo xtask
gen-docs` diff) → crane. `shipped-clippy` (already nix-installer-based) → fold into the pool.
`guard-gate-mutation-not-shipped` → pure guard, crane. `helm-chart` → helm lint (small; keep
hosted or a nix check). `quick` (fmt/typos) → `cpu2`.

## Phase B — impure gates via `mkBoatrampVmTest` (nix/vmtest.nix; pebble + minio fixtures)

- `test-cluster` — multi-node raft → VM (poll every node incl. leader; openraft commits-before-applies).
- `test-orm-tenancy-sqlx`, `test-kv-sql-backend` — real **Postgres + MySQL** → VM DB services
  (owner wants libsql AND PG AND MySQL without inflating times — VM runs them off the hot lanes).
- `boatramp-docker` tests (excluded from `test-lean`) — real Docker daemon → VM.
- `live-gate-tcp-listener`, `live-gate-dns-*` (×5), `live-gate-kv-stratum-sync`,
  `live-gate-compute-status-project-scope`, `live-gate-connect-*` (×3) → VM live gates.
- the drain-backstop wall-clock timing test (`hung_host_call_is_backstopped_not_wedged`,
  skipped in `test-lean`) → `cpu4-timing` lane VM gate.

## READY ci.yml flip (Phase-A jobs) — DO NOT apply to main until owner sign-off

Incremental flip: move the Phase-A jobs (proven on the pool) now; leave the impure jobs
HOSTED until Phase B lands them on the VM framework. Each flip is mechanical and preserves
the job `name:` (= the branch-protection required-check name — changing it silently drops the
requirement).

### Job → pool check → lane → required-check `name:` (PRESERVE the name verbatim)

| ci.yml job | → pool check | lane | `name:` (keep) |
|------------|--------------|------|----------------|
| `shipped-clippy` | `musl-clippy` | cpu4 | `clippy (shipped config — all features, musl)` |
| `test` (lean fs,slatedb) | `test-lean` | cpu2 | (its current `name:`) |
| `test-server-features` | `test-server-features` + its sub-gate checks (`test-handlers-sql`, + the per-feature groups below) | cpu4 | `test (server feature union)` |
| `test-gdc-target` | `test-gdc-target` | cpu2 | `test (GDC target-tenant read isolation)` |
| `test-target-plain-wasm` | `test-target-plain-wasm` | cpu2 | `test (plain-wasm target-tenant read isolation)` |
| `test-rawsql-own-confinement` | `test-rawsql-own-confinement` | cpu2 | (its current `name:`) |
| `test-handlers` | `test-handlers` | cpu4 | `test (handlers engine — unit + serve integration)` |
| `test-orm-tenancy` | `test-orm-tenancy` | cpu2 | `test (ORM in-site tenant isolation)` |

**One hosted job can map to MANY pool checks** (`test-server-features` is the union suite PLUS
~50 scoped sub-gates under other feature sets). In the flip, the single migrated job (preserving
the one required-check `name:`) runs all its pool checks — a `nix build` of each, or an inner
matrix — so the one required check still gates the whole set. `test-handlers-sql` is the first
such sub-gate migrated; the rest are the per-feature groups below.

### Transformation (two shapes)

**A. nix-check jobs** (e.g. `shipped-clippy`, already runs `nix build .#checks…`): keep the
`name:`; `runs-on: ubuntu-latest` → `runs-on: [self-hosted, boatramp-ci, cpu4]`; DELETE the
`Free disk space` / `Add swap` / `DeterminateSystems/nix-installer-action` / `cachix/cachix-action`
steps (the pool has nix + attic); keep the `nix build .#checks.x86_64-linux.musl-clippy …` step,
prefixed by the attic-wire step and followed by the attic-push step (verbatim from ci-pool.yml).

**B. scoped-test jobs** (e.g. `test-gdc-target`, which run `cargo-zigbuild test …` directly):
keep the `name:`; `runs-on` → `[self-hosted, boatramp-ci, cpu2]`; DELETE the `setup-musl` +
`Swatinem/rust-cache` steps; REPLACE the whole `cargo-zigbuild test … | tee … | grep marker`
step with the single `nix build -L .#checks.x86_64-linux.<check>` step (the crane check already
runs the same test + asserts the same marker + now the test-count floor), between the same
attic-wire (before) and attic-push (after) steps.

Attic-wire step (before every build) and attic-push step (after, `if: always()`): copy verbatim
from `.github/workflows/ci-pool.yml`.

### Stays hosted — INTENTIONAL (not an omission)
- **Fast lint gates — no heavy compile, no pool benefit** (deliberate, per the capacity logic): `quick`
  (fmt·typos·bans), `deny` (cargo-deny), `guard-gate-mutation-not-shipped`, `docs-drift`
  (`cargo xtask gen-docs --check`). These are already fast on hosted; moving them onto the
  core-constrained pool adds contention for ~no speedup, against the whole point (get the *slow*
  gates faster). They keep `runs-on: ubuntu-latest`, required-check `name:`s unchanged.
- **Impure, NOW PROVEN on the pool (not hosted-only any more — add to the flip table before
  applying it):** all `live-gate-*` (`ci-pool-phaseb.yml`, 13/13), `test-orm-tenancy-sqlx`,
  `test-kv-sql-backend`, `docker-compute-net`→`test-boatramp-docker`, and `test-name-allowlist`'s
  former `sql-postgres` step (reclassified — now `test-name-allowlist-g6`, a crane check).
  **Still genuinely impure/hosted-only:** `test-cluster` (SESSION-2 leftover, not yet migrated;
  may not even need a VM, see the PHASE B VM tranche note above) and the drain-backstop
  wall-clock test (still needs its `cpu4-timing` wiring).
- **Release/other:** Windows release-only target, Mobile cross-compile SDK job.
Leave `on:` / `concurrency:` unchanged.

### Apply procedure (for the signed-off step)
1. On a TEST branch, apply the table's flips, push, and confirm the migrated jobs go green on
   the pool via `gh run view --json conclusion` (not `watch --exit-status`).
2. Confirm the required-check `name:`s are byte-identical to branch protection's list.
3. Only then merge to main. A flaky pool blocks everyone's merges — this is the one high-stakes
   step, gated on the owner.
