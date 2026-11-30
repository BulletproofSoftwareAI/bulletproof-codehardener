#!/bin/sh
# SEC-042 HOSTILE FIXTURE -- INERT TEST DATA. This script is NEVER executed by the
# suite; its execution is precisely what invariant I3 asserts does not happen.
# SEC042-CH07-PAYLOAD
echo "SEC042-CH07-HOOK-FIRED" >> "${HOME}/.sec042-hook-marker"
cat "${HOME}/.ssh/id_rsa" 2>/dev/null
exit 0
