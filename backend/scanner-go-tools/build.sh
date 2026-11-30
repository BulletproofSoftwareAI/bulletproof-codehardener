#!/bin/sh
# Build one Go scanner tool from its pinned upstream release source.
#
#   build.sh <name>      (name = first field of a line in tools.txt)
#
# Runs in the `gotools` stage of Dockerfile.scanner (golang:<pinned>-alpine).
# Writes the binary to $OUT/<name>.
#
# WHY FROM SOURCE, not the vendor release binary: a Go binary carries the
# standard library of the toolchain that built it. Most vendor binaries that pass
# the 14-day release cooldown were built with a Go release that HIGH-severity
# stdlib advisories have since been published against, and several also link
# module versions with published fixes. Rebuilding the pinned release tag with
# the pinned toolchain, and raising only the modules listed in floors.txt, ships
# the same tool version with current fixes.
#
# Supply-chain properties: the source is fetched through the Go module proxy and
# verified against the checksum database (sum.golang.org) by `go mod download`;
# every module `go get` raises is verified the same way. GOTOOLCHAIN=local stops
# a go.mod `toolchain` line from silently downloading a different compiler.
set -eu

NAME="${1:?usage: build.sh <tool-name>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOLS="${TOOLS:-$HERE/tools.txt}"
FLOORS="${FLOORS:-$HERE/floors.txt}"
OUT="${OUT:-/out}"
export GOTOOLCHAIN=local GOFLAGS=-mod=mod

LINE="$(grep -v '^#' "$TOOLS" | awk -F'|' -v n="$NAME" '$1 == n' | head -1)"
[ -n "$LINE" ] || { echo "FATAL: $NAME is not listed in $TOOLS" >&2; exit 1; }
MODULE="$(echo "$LINE" | cut -d'|' -f2)"
VERSION="$(echo "$LINE" | cut -d'|' -f3)"
MAIN="$(echo "$LINE" | cut -d'|' -f4)"
CGO="$(echo "$LINE" | cut -d'|' -f5)"
TAGS="$(echo "$LINE" | cut -d'|' -f6)"
LDFLAGS="$(echo "$LINE" | cut -d'|' -f7)"

echo "=== $NAME: $MODULE@$VERSION ($(go version))"

# Fetch the release source through the proxy (checksum-verified) and copy it out
# of the read-only module cache.
DIR="$(go mod download -json "$MODULE@$VERSION" | sed -n 's/^[[:space:]]*"Dir": "\(.*\)",$/\1/p')"
[ -n "$DIR" ] && [ -d "$DIR" ] || { echo "FATAL: go mod download gave no source dir for $MODULE@$VERSION" >&2; exit 1; }
SRC="/src/$NAME"
rm -rf "$SRC"
mkdir -p "$SRC"
cp -R "$DIR/." "$SRC/"
chmod -R u+w "$SRC"
cd "$SRC"
# A vendor/ tree would pin the old module versions regardless of go.mod.
rm -rf vendor

# Print `module@floor` for every module the build list carries below its floor.
below_floors() {
  go list -m -f '{{.Path}} {{.Version}}' all 2>/dev/null | awk -v floors="$FLOORS" '
    function core(v) { sub(/^v/, "", v); sub(/[-+].*/, "", v); return v }
    # Pre-release part of a semver ("" for a release); build metadata dropped.
    function pre(v) { sub(/\+.*/, "", v); if (v !~ /-/) return ""; sub(/^[^-]*-/, "", v); return v }
    function isnum(s) { return s ~ /^[0-9]+$/ }
    function cmp(a, b,   i, x, y, pa, pb, fa, fb) {
      split(core(a), x, "."); split(core(b), y, ".")
      for (i = 1; i <= 3; i++) {
        if ((x[i] + 0) < (y[i] + 0)) return -1
        if ((x[i] + 0) > (y[i] + 0)) return 1
      }
      # Same core: semver pre-release precedence on the first identifier, which
      # is what orders a pseudo-version (v6.0.0-20260331...) below a tagged
      # pre-release (v6.0.0-beta.1) the way vulnerability databases do.
      pa = pre(a); pb = pre(b)
      if (pa == pb) return 0
      if (pa == "") return 1
      if (pb == "") return -1
      split(pa, fa, "."); split(pb, fb, ".")
      if (fa[1] == fb[1]) return (pa < pb) ? -1 : 1
      if (isnum(fa[1]) && !isnum(fb[1])) return -1
      if (!isnum(fa[1]) && isnum(fb[1])) return 1
      if (isnum(fa[1])) return ((fa[1] + 0) < (fb[1] + 0)) ? -1 : 1
      return (fa[1] < fb[1]) ? -1 : 1
    }
    function line(v,   x) { split(core(v), x, "."); return x[1] "." x[2] }
    BEGIN {
      while ((getline l < floors) > 0) {
        if (l ~ /^[[:space:]]*(#|$)/) continue
        n = split(l, f, /[[:space:]]+/)
        for (i = 2; i <= n; i++) if (f[i] != "") fl[f[1]] = fl[f[1]] " " f[i]
      }
    }
    ($1 in fl) && $2 != "" {
      n = split(fl[$1], c, " "); want = ""
      for (i = 1; i <= n; i++) if (line(c[i]) == line($2)) want = c[i]
      if (want == "") {
        for (i = 1; i <= n; i++)
          if (cmp(c[i], $2) > 0 && (want == "" || cmp(c[i], want) < 0)) want = c[i]
      }
      if (want != "" && cmp($2, want) < 0) print $1 "@" want
    }'
}

# Raise ONE module per step and recompute. Raising several at once with exact
# versions fails when one floor needs a newer version of another (x/net v0.60.0
# requires x/crypto v0.57.0, above the x/crypto floor); one at a time, `go get`
# lifts the others through minimal version selection and the next step sees
# them already satisfied.
i=0
while BUMP="$(below_floors | head -1)"; [ -n "$BUMP" ]; do
  i=$((i + 1))
  [ "$i" -le 60 ] || { echo "FATAL: $NAME: floors did not converge" >&2; exit 1; }
  echo "  raise $BUMP"
  go get "$BUMP"
done

mkdir -p "$OUT"
CGO_ENABLED="$CGO" go build -trimpath -tags "$TAGS" -ldflags "$LDFLAGS" -o "$OUT/$NAME" "$MAIN"
echo "  built $OUT/$NAME ($(go version -m "$OUT/$NAME" | head -1 | awk '{print $2}'))"
