#!/bin/sh
# Record what the rule set consists of, so that a scan can tell it from an empty, partial or altered one
# (src/services/scanners/sast-rules.ts checks it before every scan).
#
#   write-manifest.sh <rules directory>
#
# MANIFEST holds the number of files, the number of rules, and the SHA-256 over the `sha256sum` lines of
# every file, sorted by path. Everything counts except LICENSES/, VERSION and MANIFEST itself.
set -eu
cd "$1"
list() { find . -type f ! -path './LICENSES/*' ! -path ./VERSION ! -path ./MANIFEST | sed 's|^\./||' | LC_ALL=C sort; }
files=$(($(list | wc -l)))
rules=$(($(list | while IFS= read -r f; do cat "$f"; echo; done | grep -cE '^ *- +id:')))
sum=$(list | while IFS= read -r f; do sha256sum "$f"; done | sha256sum | cut -d' ' -f1)
test "$files" -gt 0
test "$rules" -gt 0
printf 'files %s\nrules %s\nsha256 %s\n' "$files" "$rules" "$sum" > MANIFEST
cat MANIFEST
