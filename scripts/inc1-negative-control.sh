#!/usr/bin/env bash
#
# INC1-06 §3.7 — OPTIONAL, OPERATOR-RUN belt-and-braces worktree replay.
#
# ############################################################################
# # THIS IS **NOT** THE NEGATIVE CONTROL.                                    #
# #                                                                          #
# # The BRD Z.2 clause-5 control is                                          #
# #   backend/src/services/scanners/inc1-negative-control.test.ts            #
# # a checked-in-fixture differential that needs no git history, runs in the  #
# # ordinary `npx vitest run`, and therefore runs in CI on a depth-1 clone.   #
# #                                                                          #
# # This script exists only for the BEHAVIOURAL suites, which cannot be       #
# # expressed as source text. Most of the INC-1 test files it copies import   #
# # symbols that do not exist at 358c7258 (`classifyCoverage`,                #
# # `applyFileInventoryCounts`, `FIXED_EXCLUSIONS`, `CROSS_ARTIFACT_DIRECTIVE`,#
# # `toNormalizedFindings`), so their failure class is `missing_symbol` — a   #
# # module-resolution error, NOT a refuted assertion. That is precisely the   #
# # weak mode INC1-06 §3.1 rejected, which is why this adds no strength.      #
# #                                                                          #
# # It writes reports/inc1/negative-control-worktree.json — a DIFFERENT       #
# # filename from the real control's artifact, so a worktree run can never    #
# # overwrite or be mistaken for the CI-recorded result.                      #
# ############################################################################
#
# Requires full git history. Never run by CI. Opens no network socket, never
# `git checkout`s or `git stash`es in the primary working tree.
#
set -euo pipefail

PRE_FIX_COMMIT="358c72587ddc6ed50d975107e1e47ae1ebc273fb"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_ROOT/reports/inc1"
OUT_FILE="$OUT_DIR/negative-control-worktree.json"
WT=""

cleanup() {
  # Trap-based cleanup so a failure never leaves a stale worktree behind.
  if [ -n "$WT" ] && [ -d "$WT" ]; then
    git -C "$REPO_ROOT" worktree remove --force "$WT" >/dev/null 2>&1 || true
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT INT TERM

cd "$REPO_ROOT"

if ! git cat-file -e "${PRE_FIX_COMMIT}^{commit}" 2>/dev/null; then
  echo "ERROR: commit $PRE_FIX_COMMIT is unreachable. This script needs FULL git history." >&2
  echo "       The REAL control (inc1-negative-control.test.ts) needs none — run that instead." >&2
  exit 1
fi

# The INC-1 test files to replay against the pre-fix tree.
TEST_FILES=(
  "backend/src/services/scanners/llm-prompt-contract.test.ts"
  "backend/src/services/scanners/inc1-negative-control.test.ts"
  "backend/src/services/reports/coverage-state.test.ts"
  "backend/src/controllers/scans.controller.test.ts"
)

WT="$(mktemp -d)/inc1-pre-fix-worktree"
git worktree add --detach "$WT" "$PRE_FIX_COMMIT" >/dev/null

# The worktree has no node_modules; symlink the primary tree's.
ln -s "$REPO_ROOT/backend/node_modules" "$WT/backend/node_modules"

for f in "${TEST_FILES[@]}"; do
  mkdir -p "$WT/$(dirname "$f")"
  cp "$REPO_ROOT/$f" "$WT/$f"
done
# The fixture the control differentials against.
mkdir -p "$WT/backend/src/services/scanners/__fixtures__/inc1-pre-fix"
cp -R "$REPO_ROOT/backend/src/services/scanners/__fixtures__/inc1-pre-fix/." \
      "$WT/backend/src/services/scanners/__fixtures__/inc1-pre-fix/"
cp "$REPO_ROOT/backend/src/services/scanners/__fixtures__/inc1-pre-fix-llm-rows.json" \
   "$WT/backend/src/services/scanners/__fixtures__/" 2>/dev/null || true

RAW_OUT="$(mktemp)"
rc=0
( cd "$WT/backend" && npx vitest run "${TEST_FILES[@]/#backend\//}" ) >"$RAW_OUT" 2>&1 || rc=$?

echo "--- worktree replay output (tail) ---"
tail -25 "$RAW_OUT"
echo "-------------------------------------"

# Classify the failure so a missing_symbol result is never mistaken for the control.
failure_class="assertion_failure"
if grep -qiE "cannot find module|does not provide an export|is not exported|failed to resolve import" "$RAW_OUT"; then
  failure_class="missing_symbol"
fi

failed_files="$(grep -oE '^ ?(FAIL|❯) +[^ ]+\.test\.ts' "$RAW_OUT" 2>/dev/null \
  | awk '{print $NF}' | sort -u | awk '{printf "\"%s\",", $0}' | sed 's/,$//')"

mkdir -p "$OUT_DIR"
PRESERVED="$OUT_DIR/negative-control-worktree.rawoutput.txt"
cp "$RAW_OUT" "$PRESERVED"
rm -f "$RAW_OUT"

cat >"$OUT_FILE" <<JSON
{
  "note": "NOT the BRD Z.2 clause-5 control. See INC1-06 §3.7 and the header of scripts/inc1-negative-control.sh. The control is backend/src/services/scanners/inc1-negative-control.test.ts, whose artifact is negative-control.json.",
  "commit": "$PRE_FIX_COMMIT",
  "timestamp": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "exitCode": $rc,
  "failedFiles": [${failed_files}],
  "failureClass": "$failure_class",
  "rawOutputPath": "reports/inc1/negative-control-worktree.rawoutput.txt"
}
JSON

echo "wrote $OUT_FILE (failureClass=$failure_class, exitCode=$rc)"

if [ "$rc" -eq 0 ]; then
  echo "NEGATIVE CONTROL VIOLATED: the INC-1 assertions PASS on the pre-fix build $PRE_FIX_COMMIT." >&2
  exit 1
fi

echo "OK: the INC-1 assertions do NOT pass on the pre-fix build (exit $rc, class $failure_class)."
