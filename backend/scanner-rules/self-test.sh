#!/bin/sh
# The installed rules work without a network: a planted flaw is found, a clean file gives nothing, and
# no rule fails to load (the adapter reports a scan with a rule error as incomplete). semgrep also says
# that it loaded as many baked rules as MANIFEST states, in the list the adapter reads.
#
#   self-test.sh <rule set>      (writes to a new directory under $TMPDIR and leaves it there)
set -eu
set=$1
prefix=$(echo "${set#/}/rules/" | tr / .)
d=$(mktemp -d)
export HOME="$d" XDG_CONFIG_HOME="$d/.config" XDG_CACHE_HOME="$d/.cache" SEMGREP_ENABLE_VERSION_CHECK=0
mkdir "$d/flawed" "$d/clean"
printf 'import subprocess\n\n\ndef ping(host):\n    subprocess.call("ping " + host, shell=True)\n' > "$d/flawed/app.py"
printf 'def add(a, b):\n    return a + b\n' > "$d/clean/app.py"

for t in flawed clean; do
  semgrep scan --config="$set/rules" --metrics=off --json -v --max-log-list-entries=10000 "$d/$t" > "$d/$t.json" 2> "$d/$t.log" || { cat "$d/$t.json"; exit 1; }
  test "$(sed -n '/^Rules:$/,/^[^-]/p' "$d/$t.log" | grep -cF -e "- $prefix")" = "$(sed -n 's/^rules //p' "$set/MANIFEST")" \
    || { echo "FATAL: semgrep did not load the rules that MANIFEST states"; cat "$d/$t.log"; exit 1; }
done
jq -e '.errors == [] and any(.results[]; .check_id | endswith("subprocess-popen-shell-true"))' "$d/flawed.json" > /dev/null \
  || { echo "FATAL: the planted flaw was not found, or a rule did not load"; cat "$d/flawed.json"; exit 1; }
jq -e '.errors == [] and .results == [] and (.paths.scanned | length) == 1' "$d/clean.json" > /dev/null \
  || { echo "FATAL: the clean file was not scanned clean"; cat "$d/clean.json"; exit 1; }
echo "=== scan rules usable without a network ==="
