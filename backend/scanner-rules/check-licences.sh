#!/bin/sh
# Count the shipped rule files per licence, from each file's own header, and fail on a header that is
# missing or unknown, on a restricted licence named in a file, or on another count than the one given.
#
#   check-licences.sh <rules directory> <MIT files> <Apache-2.0 files> <LGPL-3.0 files>
#
# NOTICE states the same three numbers. This reads the files again; it does not use select-rules.sh's list.
set -eu
cd "$1"
found=$(find . -type f ! -path './LICENSES/*' ! -path ./VERSION ! -path ./MANIFEST | LC_ALL=C sort | while IFS= read -r f; do
  header=$(sed -n 's/^# License: *//p' "$f" | sed 's/^License: *//' | sort -u)
  if grep -qiE 'commons clause|enterprise edition' "$f"; then header="restricted: $header"; fi
  case "$header" in
    ('MIT (c) GitLab Inc.') echo MIT ;;
    ('Apache 2.0 (c) gosec') echo Apache-2.0 ;;
    ('GNU Lesser General Public License v3.0') echo LGPL-3.0 ;;
    (*) echo "UNKNOWN $f ($(echo "${header:-no licence header}" | tr '\n' ';'))" ;;
  esac
done)
if echo "$found" | grep '^UNKNOWN'; then echo "FATAL: rule files without a known licence header"; exit 1; fi
bad=0
for want in "MIT $2" "Apache-2.0 $3" "LGPL-3.0 $4"; do
  n=$(echo "$found" | grep -cx "${want% *}" || true)
  echo "$n files: ${want% *}"
  if [ "$n" -ne "${want#* }" ]; then echo "FATAL: ${want#* } files expected"; bad=1; fi
done
exit $bad
