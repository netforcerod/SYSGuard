#!/bin/bash
set -uo pipefail

source "$1"

COLOR_STDOUT=1
COLOR_STDERR=1
REPORT_REQUESTED=0
REPORT_SNAPSHOT=""

LOG_FILE="$CASE_DIR/main.log"
LOCK_FILE="$CASE_DIR/sysguard.lock"
FLOCK=/usr/bin/flock

OUTPUT="$CASE_DIR/temporary-output"
TMP_FILES=("$OUTPUT")

: > "$LOG_FILE"

exec {LOCK_FD}> "$LOCK_FILE"
"$FLOCK" -n "$LOCK_FD" || exit 99

# Same EXIT trap used by the operational CLI.
trap cleanup EXIT

fake_backend() {
    printf '%s' "$SG_PROGRESS_PID" > "$CASE_DIR/worker.pid"
    : > "$CASE_DIR/ready"

    printf 'Backend avviato\n'

    if [[ "$SIGNAL_TEST" == normal ]]; then
        sleep 0.35
        return 17
    fi

    sleep 30
}

if [[ "$BACKEND_MODE" == pipeline ]]; then
    run_logged --progress "Analisi sintetica..." \
        "$OUTPUT" fake_backend
    RC=$?
else
    progress_start "$COLOR_STDERR" "Analisi sintetica..."
    fake_backend > "$OUTPUT" 2>&1
    RC=$?
    progress_stop
fi

exit "$RC"
