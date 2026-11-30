#!/usr/bin/env bash
#
# INC1-06 §3.2 — one-shot generator for the pre-fix negative-control fixture.
#
# BRD Appendix Z.2 clause 5 requires the INC-1 assertion suite to FAIL against the
# pre-fix commit 358c7258. The chosen mechanization (INC1-06 §3.1, Candidate 3) is a
# filesystem differential against byte-exact snapshots of the pre-fix sources, so the
# control needs no git history at test time and runs unchanged on a depth-1 CI clone.
#
# This script produces those snapshots. It requires full git history and is run ONCE,
# by the builder, on a full clone. It is NEVER run by CI and NEVER run by the test.
#
# It writes only the eight files under
# backend/src/services/scanners/__fixtures__/inc1-pre-fix/. It does not `git checkout`,
# does not `git stash`, and does not otherwise touch the primary working tree.
#
set -euo pipefail

PRE_FIX_COMMIT="358c72587ddc6ed50d975107e1e47ae1ebc273fb"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE_DIR="$REPO_ROOT/backend/src/services/scanners/__fixtures__/inc1-pre-fix"
MANIFEST="$FIXTURE_DIR/manifest.json"

cd "$REPO_ROOT"

if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: manifest not found at $MANIFEST" >&2
  echo "The manifest is checked in alongside this script and pins the expected digests." >&2
  exit 1
fi

if ! git cat-file -e "${PRE_FIX_COMMIT}^{commit}" 2>/dev/null; then
  echo "ERROR: commit $PRE_FIX_COMMIT is not reachable from this clone." >&2
  echo "This script needs FULL git history. On a shallow clone, fetch it first:" >&2
  echo "  git fetch --unshallow" >&2
  exit 1
fi

# Read the manifest with node (already a dependency of this repo) rather than jq,
# which is not guaranteed present. A tab-separated stream keeps this readable by
# stock bash 3.2 (macOS default), so no `mapfile`/`readarray`.
ENTRY_STREAM="$(node -e '
  const m = require(process.argv[1]);
  for (const f of m.files) console.log([f.path, f.fixture, f.bytes, f.sha256].join("\t"));
' "$MANIFEST")"

if [ -z "$ENTRY_STREAM" ]; then
  echo "ERROR: manifest lists no files." >&2
  exit 1
fi

mkdir -p "$FIXTURE_DIR"

fail=0
count=0
printf '%-52s %10s %10s %s\n' "FIXTURE" "BYTES" "EXPECTED" "SHA-256"
printf '%s\n' "----------------------------------------------------------------------------------------"

while IFS=$'\t' read -r src fixture want_bytes want_sha; do
  [ -n "$src" ] || continue
  count=$((count + 1))
  dest="$FIXTURE_DIR/$fixture"

  if ! git show "${PRE_FIX_COMMIT}:${src}" >"$dest"; then
    echo "ERROR: git show ${PRE_FIX_COMMIT}:${src} failed" >&2
    fail=1
    continue
  fi

  got_bytes=$(wc -c <"$dest" | tr -d ' ')
  got_sha=$(shasum -a 256 "$dest" | cut -d' ' -f1)

  status="OK"
  if [ "$got_bytes" != "$want_bytes" ] || [ "$got_sha" != "$want_sha" ]; then
    status="MISMATCH"
    fail=1
  fi

  printf '%-52s %10s %10s %s  %s\n' "$fixture" "$got_bytes" "$want_bytes" "${got_sha:0:16}…" "$status"
  if [ "$status" = "MISMATCH" ]; then
    echo "         expected sha256 $want_sha" >&2
    echo "         actual   sha256 $got_sha" >&2
  fi
done <<EOF
$ENTRY_STREAM
EOF

printf '%s\n' "----------------------------------------------------------------------------------------"

if [ "$fail" -ne 0 ]; then
  echo "FAILED: at least one fixture does not match the manifest's pinned digest." >&2
  echo "The fixture must be byte-exact — the negative control's integrity depends on it." >&2
  exit 1
fi

echo "$count/$count SHA-256 matches against $MANIFEST (pre-fix commit $PRE_FIX_COMMIT)"
