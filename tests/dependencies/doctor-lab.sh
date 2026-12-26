#!/bin/bash
# Laboratory bootstrap: no external utility before Python verification.
set -uo pipefail

if [[ ! -f /usr/bin/python3 || ! -x /usr/bin/python3 ]]; then
    printf '[ERROR] Python di sistema assente o non eseguibile: /usr/bin/python3\n' >&2
    exit 1
fi
if ! /usr/bin/python3 -I -B -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' >/dev/null 2>&1; then
    printf '[ERROR] Python di sistema non utilizzabile o versione inferiore a 3.10.\n' >&2
    exit 1
fi
here="${BASH_SOURCE[0]%/*}"
if [[ "$here" == "${BASH_SOURCE[0]}" ]]; then here=.; fi
if [[ ! -f "$here/sysguard-doctor-lab.py" || ! -r "$here/sysguard-doctor-lab.py" ]]; then
    printf '[ERROR] Helper Doctor di laboratorio non disponibile.\n' >&2
    exit 1
fi
exec /usr/bin/python3 -I -B "$here/sysguard-doctor-lab.py" "$@"
