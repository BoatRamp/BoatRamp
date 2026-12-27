#!/usr/bin/env bash
# Per-crate feature sweep: `cargo clippy -p <crate> --all-targets -- -D warnings`, with the crate's
# DEFAULT features and with `--no-default-features`, for every publishable crate. A workspace-wide
# `--all-features` build unifies features across crates, so it never sees code that only compiles
# (or only goes unused) when a crate is built on its own — the breakage a downstream user of one
# published crate hits. The crate list is the justfile's `crate_order` (the one source of truth for
# what is publishable, kept complete by `scripts/check-crate-order.mjs`).
#
#   scripts/clippy-feature-sweep.sh                 # every crate, both modes
#   scripts/clippy-feature-sweep.sh boatramp-core   # just these crates
#
# Reuses the normal target dir (CARGO_TARGET_DIR if set), so a warm cache keeps it cheap. Prints one
# line per crate and mode, and exits non-zero listing every failure (it does not stop at the first).
# To sweep another target from a dev box: SWEEP_CARGO=cargo-zigbuild SWEEP_TARGET=<triple> (for
# example x86_64-unknown-linux-musl inside `nix develop`).
set -uo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if [[ $# -gt 0 ]]; then
  crates=("$@")
else
  line="$(grep -E '^crate_order[[:space:]]*:=[[:space:]]*"' justfile)" \
    || { echo "justfile has no crate_order line" >&2; exit 2; }
  list="${line#*\"}"
  list="${list%\"*}"
  read -r -a crates <<<"$list"
fi
[[ ${#crates[@]} -gt 0 ]] || { echo "no crates to sweep" >&2; exit 2; }

failed=()
for crate in "${crates[@]}"; do
  for mode in default no-default; do
    flags=()
    [[ $mode == no-default ]] && flags=(--no-default-features)
    [[ -n "${SWEEP_TARGET:-}" ]] && flags+=(--target "$SWEEP_TARGET")
    log="$(mktemp)"
    # `-D warnings` covers rustc/clippy lints; cargo's own `unused_dependencies` (cargo 1.101+) only
    # warns, so a dependency a crate's own feature set leaves unused is caught here explicitly.
    if "${SWEEP_CARGO:-cargo}" clippy -p "$crate" "${flags[@]}" --all-targets --locked -- -D warnings >"$log" 2>&1 \
      && ! grep -q 'warning: unused dependency' "$log"; then
      echo "ok    $crate ($mode)"
    else
      echo "FAIL  $crate ($mode)"
      grep -E '^(error|warning)|^ +--> ' "$log" | head -40 | sed 's/^/      /'
      failed+=("$crate ($mode)")
    fi
    rm -f "$log"
  done
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo
  echo "${#failed[@]} crate build(s) failed clippy on their own feature set:"
  printf '  %s\n' "${failed[@]}"
  exit 1
fi
echo
echo "all ${#crates[@]} crates clean with default and no-default features"
