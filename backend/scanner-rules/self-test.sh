#!/bin/sh
# The installed rules work without a network: a planted flaw is found, a clean file gives nothing, and
# no rule fails to load (the adapter reports a scan with a rule error as incomplete).
#
#   self-test.sh <rules directory>      (writes to a new directory under $TMPDIR and leaves it there)
set -eu
rules=$1
d=$(mktemp -d)
export HOME="$d" XDG_CONFIG_HOME="$d/.config" XDG_CACHE_HOME="$d/.cache" SEMGREP_ENABLE_VERSION_CHECK=0
mkdir "$d/flawed" "$d/clean"
printf 'import subprocess\n\n\ndef ping(host):\n    subprocess.call("ping " + host, shell=True)\n' > "$d/flawed/app.py"
printf 'def add(a, b):\n    return a + b\n' > "$d/clean/app.py"

for t in flawed clean; do
  semgrep scan --config="$rules" --metrics=off --json --quiet "$d/$t" > "$d/$t.json" || { cat "$d/$t.json"; exit 1; }
done
jq -e '.errors == [] and any(.results[]; .check_id | endswith("subprocess-popen-shell-true"))' "$d/flawed.json" > /dev/null \
  || { echo "FATAL: the planted flaw was not found, or a rule did not load"; cat "$d/flawed.json"; exit 1; }
jq -e '.errors == [] and .results == [] and (.paths.scanned | length) == 1' "$d/clean.json" > /dev/null \
  || { echo "FATAL: the clean file was not scanned clean"; cat "$d/clean.json"; exit 1; }
echo "=== scan rules usable without a network ==="
