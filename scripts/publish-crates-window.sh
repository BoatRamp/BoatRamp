#!/usr/bin/env bash
# One crates.io Trusted Publishing token WINDOW of the release `crates-io` job (release.yml).
#
# The job mints a short-lived token (30 minutes) right before this step; publishing all of
# `crate_order` can outlast it. So `just publish` runs with PUBLISH_TOKEN_DEADLINE = now + 25 min
# (a 5-minute margin for the upload in flight) and stops with exit 75 instead of starting an
# upload past it. This step then reports `done=false` and the job's next window mints a fresh token
# and runs it again — `just publish` is resumable (the registry guard skips every version already
# published, ours and identical). Any other failure fails the step.
#
# Writes `done=true|false` to $GITHUB_OUTPUT. Needs CARGO_REGISTRY_TOKEN (the window's token).
set -uo pipefail

[[ -n "${CARGO_REGISTRY_TOKEN:-}" ]] || { echo "::error::no crates.io token for this window" >&2; exit 1; }
window_secs="${PUBLISH_WINDOW_SECS:-1500}"
export PUBLISH_TOKEN_DEADLINE=$(( $(date +%s) + window_secs ))

just publish
rc=$?
case "$rc" in
  0) echo "done=true" >> "${GITHUB_OUTPUT:-/dev/null}" ;;
  75)
    echo "::notice::token window used up; the next window resumes with a fresh token"
    echo "done=false" >> "${GITHUB_OUTPUT:-/dev/null}"
    ;;
  *) exit "$rc" ;;
esac
