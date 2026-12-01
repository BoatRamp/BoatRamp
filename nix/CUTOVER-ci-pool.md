# CI cutover to the self-hosted `boatramp-ci` pool — working checklist

Goal: move the slow merge gates off GitHub-hosted (`ubuntu-latest`, 30-47 min) onto the
nix-native crane/VM pool (~5-12 min warm, attic-cached). Staged on `ci-pool.yml` (branch
`feat/ci-cutover`); `ci.yml`'s `runs-on` is flipped only after the owner signs off.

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

## Done + PROVEN green on the pool (ci-pool.yml)

- `musl-clippy` — all-features musl clippy, the 32-min hosted gate → `cpu4`. **The headline.**
- `test-lean`, `test-gdc-target`, `test-target-plain-wasm`, `test-rawsql-own-confinement`
  — libsql scoped test lanes → `cpu2`. (Already proven in ci-nix-spike; re-homed to lanes.)

All are already exposed as `.#checks.x86_64-linux.<name>` in flake.nix. Attic substitution
of the heavy dep closure (wasmtime/cranelift/cedar) confirmed — only boatramp's own crates
recompile per run.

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
**TODO seam:** add a `testCountFloor` param to check-musl.nix (run `--list | count >= floor`,
anti-silent-drop) to preserve the `test-count-baseline` tripwire faithfully.

### Other pure test-* jobs → `mkMuslScopedTest` on `cpu2`
`test-handlers` (floor `HANDLERS_MIN`), `test-slatedb-wal-recovery` (slatedb),
`test-orm-tenancy` (libsql), `test-name-allowlist`, `test-wildcard-consumer`. Each: read its
`cargo-zigbuild test -p <pkg> --features <X> <names>` + marker from ci.yml, mirror 1:1.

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

## The ci.yml flip (DO NOT do until owner sign-off)

1. For each migrated job: `runs-on: ubuntu-latest` → `runs-on: [self-hosted, boatramp-ci, <lane>]`
   and replace the hosted build steps with the attic-wire + `nix build .#checks...` + attic-push
   steps (as in ci-pool.yml). **Preserve the job `name:`** so branch-protection required-check
   names still match (else the merge gate silently stops requiring them).
2. Keep GitHub-hosted ONLY for: the Windows release-only target, the Mobile cross-compile SDK job.
3. Preserve `on:`/`concurrency:` unchanged.
4. Prove the full migrated ci.yml green on a test branch, then PAUSE — a flaky pool blocks
   everyone's merges; the flip is the one high-stakes step.
