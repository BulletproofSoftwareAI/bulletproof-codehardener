#!/bin/sh
# Copy the rules this image may redistribute from an unpacked GitLab sast-rules release.
#
#   select-rules.sh <unpacked release> <new destination>
#
# The rules go to rules/ in the destination, which is the folder semgrep reads, and nothing else does: the
# licence texts and the list of files go to LICENSES/ beside it.
#
# The release mixes licences, and every rule file names its own in a `# License:` header. Only the
# files whose header is on the list below are copied, unchanged:
#   MIT (GitLab Inc.), Apache-2.0 (gosec), LGPL-3.0 (njsscan and mobsfscan).
# Left out: rules/lgpl-cc (Commons Clause: no right to sell), the GitLab Enterprise Edition rules in
# rules/gitlab (production use needs a subscription) and c/ (GPL-2.0). A file with another header, two
# different ones or none is left out too, so a later release cannot bring a licence in unseen.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$1
dest=$2
mkdir "$dest"
mkdir "$dest/LICENSES" "$dest/rules"

cd "$src"
find csharp go java javascript python scala rules/gitlab rules/lgpl -type f -name '*.yml' | sort |
while IFS= read -r f; do
  # `License: License: MIT` is one file's own spelling.
  header=$(sed -n 's/^# License: *//p' "$f" | sed 's/^License: *//' | sort -u)
  case "$header" in
    'MIT (c) GitLab Inc.' | 'Apache 2.0 (c) gosec' | 'GNU Lesser General Public License v3.0') ;;
    *) continue ;;
  esac
  # Any restricted licence named in the file, whatever its header says.
  if grep -qiE 'commons clause|enterprise edition' "$f"; then continue; fi
  # semgrep 1.189.0 cannot parse this rule's pattern, and one rule error marks every scan incomplete.
  if [ "$f" = csharp/crypto/rule-CertificateValidationDisabled.yml ]; then continue; fi
  mkdir -p "$dest/rules/$(dirname "$f")"
  cp "$f" "$dest/rules/$f"
  printf '%s\t%s\n' "$header" "$f"
done > "$dest/LICENSES/files.tsv"

cp "$here"/licenses/*.txt "$dest/LICENSES/"
cp LICENSE "$dest/LICENSES/MIT-GitLab.txt"
cp rules/lgpl/LICENSE "$dest/LICENSES/LGPL-3.0.txt"
cut -f1 "$dest/LICENSES/files.tsv" | sort | uniq -c
