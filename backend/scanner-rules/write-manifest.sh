#!/bin/sh
# Record what the rule set consists of, so that a scan can tell it from an empty, partial or altered one
# (src/services/scanners/sast-rules.ts checks it before every scan).
#
#   write-manifest.sh <rule set>        (semgrep reads its rules/; MANIFEST is written beside that)
#
# MANIFEST holds the number of files in rules/, the number of rules in them, and the SHA-256 over that
# number and the `sha256sum` lines of every file, sorted by path. Every file in rules/ counts.
set -eu
cd "$1/rules"
list() { find . -type f | sed 's|^\./||' | LC_ALL=C sort; }
files=$(($(list | wc -l)))
rules=$(($(list | while IFS= read -r f; do cat "$f"; echo; done | grep -cE '^ *- +id:')))
sum=$({ echo "rules $rules"; list | while IFS= read -r f; do sha256sum "$f"; done; } | sha256sum | cut -d' ' -f1)
test "$files" -gt 0
test "$rules" -gt 0
printf 'files %s\nrules %s\nsha256 %s\n' "$files" "$rules" "$sum" > ../MANIFEST
cat ../MANIFEST
