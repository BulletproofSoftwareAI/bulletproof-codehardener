#!/usr/bin/env bash
#
# BRD §6 proof-scan harness — single operator entry point.
#
# The harness itself lives in backend/tests/acceptance/. This wrapper exists so
# there is one command to remember, and so the QUOTA-SPENDING subcommand is
# visibly separated from the three that are free.
#
#   dry-run            FREE. Runs the §6.2 MUST-FIND set against the two recorded
#                      A/B arms. fixed.json must PASS, shipped.json must FAIL.
#                      This is the harness proving it discriminates.
#   negative-control   FREE. BRD Appendix Z.2 clause 5 against the pre-fix ref
#                      358c7258 — static markers via a throwaway git worktree,
#                      plus the recorded pre-fix baseline. Records the result.
#   preflight          FREE. Every precondition of the live scan, asserted
#                      without starting one: fixture pin, API health, dev auth,
#                      backend build freshness, database reachability.
#   test               FREE. The harness's own vitest suite + typecheck.
#   live               *** SPENDS ANTHROPIC QUOTA ***. The real proof scan:
#                      >=2 independent deep scans of the pinned fixture, both
#                      recorded (NFR-SB-D002).
#
# Artifacts are written to reports/brd6-proof/ and are never overwritten.
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BACKEND="${REPO_ROOT}/backend"

usage() {
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  echo
  echo "usage: $(basename "$0") {dry-run|negative-control|preflight|test|live} [args...]"
}

cmd="${1:-}"
shift || true

case "${cmd}" in
  dry-run)
    echo "### FREE — no Anthropic quota is spent by this subcommand."
    echo
    echo "=== ARM 1/2: fixed.json (BRD §6.1 'Recorded target behavior') — MUST PASS ==="
    npx --prefix "${BACKEND}" tsx "${BACKEND}/tests/acceptance/cli/assert-findings.ts" \
      "${REPO_ROOT}/reports/llm-scan-ab/fixed.json" --expect PASS "$@"
    echo
    echo "=== ARM 2/2: shipped.json (BRD §6.1 'Recorded pre-fix baseline') — MUST FAIL ==="
    npx --prefix "${BACKEND}" tsx "${BACKEND}/tests/acceptance/cli/assert-findings.ts" \
      "${REPO_ROOT}/reports/llm-scan-ab/shipped.json" --expect FAIL "$@"
    echo
    echo "### Both expectations met: the assertion set passes the known-good and fails the known-bad."
    ;;

  negative-control)
    echo "### FREE — static source comparison plus the recorded pre-fix baseline."
    npx --prefix "${BACKEND}" tsx "${BACKEND}/tests/acceptance/cli/negative-control.ts" "$@"
    ;;

  preflight)
    echo "### FREE — asserts every precondition and stops before starting a scan."
    npx --prefix "${BACKEND}" tsx "${BACKEND}/tests/acceptance/cli/run-proof-scan.ts" \
      --preflight-only "$@"
    ;;

  test)
    echo "=== typecheck ==="
    ( cd "${BACKEND}" && npx tsc --noEmit -p tests/acceptance/tsconfig.json )
    echo "typecheck OK"
    echo "=== vitest ==="
    ( cd "${BACKEND}" && npx vitest run --config tests/acceptance/vitest.config.ts "$@" )
    ;;

  live)
    cat <<'WARN'
################################################################################
#  THIS SPENDS REAL ANTHROPIC QUOTA.
#
#  It runs >=2 independent `deep` scans of the pinned fixture through the
#  product's own pipeline, each invoking the LLM analyzer stages.
#
#  Every precondition is asserted first; if any fails, nothing is scanned and
#  nothing is spent.
################################################################################
WARN
    npx --prefix "${BACKEND}" tsx "${BACKEND}/tests/acceptance/cli/run-proof-scan.ts" "$@"
    ;;

  ''|-h|--help|help)
    usage
    ;;

  *)
    echo "unknown subcommand: ${cmd}" >&2
    usage >&2
    exit 2
    ;;
esac
