#!/bin/sh
# Run every repository-code marker fixture in a scanner image, one throwaway
# container each (--rm, --network none, --init, --pids-limit 512, a timeout
# inside), and print one
# `RCM <fixture> ... markers=<n> ...` line per fixture. See run-marker.cjs.
#   sh run-markers.sh <image> <optin 0|1> [fixture...]
# Default mode (optin 0) must give markers=0 on every line.
set -u
IMG=$1; OPTIN=$2; shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(ls "$HERE/fixtures")
# The worker refuses to start with the published placeholder secrets: random per-run values.
rnd() { head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
for f in "$@"; do
  docker run --rm --label watchtower.enable=false --network none --no-healthcheck --init --pids-limit 512 \
    -e JWT_SECRET="rcm-$(rnd)" -e INTERNAL_API_KEY="rcm-$(rnd)" \
    -v "$HERE:/rcm:ro" "$IMG" timeout 600 node /rcm/run-marker.cjs "/rcm/fixtures/$f" "$OPTIN" 2>/dev/null \
    | grep '^RCM ' || echo "RCM $f optin=$OPTIN markers=? [container-failed]"
done
