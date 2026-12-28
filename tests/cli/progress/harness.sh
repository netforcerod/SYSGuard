#!/bin/bash
set -euo pipefail

source "$1"

trap progress_cleanup EXIT
trap 'exit 143' TERM

if [[ "${3:-normal}" == lock ]]; then
    LOCK_FILE="${WORKER_FILE}.lock"
    exec {LOCK_FD}> "$LOCK_FILE"
    flock -n "$LOCK_FD"
fi

progress_start "$2" "Controllo in corso..."

FIRST="$SG_PROGRESS_PID"

progress_start "$2" "Secondo avvio"

test "$FIRST" = "$SG_PROGRESS_PID"

printf '%s' "$SG_PROGRESS_PID" > "$WORKER_FILE"

if [[ "${3:-normal}" == lock ]]; then
    test -n "$SG_PROGRESS_PID"
    sleep 0.2
    exec {LOCK_FD}>&-
    flock -n "$LOCK_FILE" true
    printf '[OK] LOCK_NOT_INHERITED\n' >&2
fi

if [[ "${3:-normal}" == term ]]; then
    sleep 0.35
    kill -TERM "$$"
fi

if ( sleep 0.35; exit 17 ); then
    RC=0
else
    RC=$?
fi

progress_stop
progress_stop

printf 'SCAN_RC=%s\n' "$RC"

exit "$RC"
