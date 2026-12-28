#!/bin/bash
set -uo pipefail

source "$1"

COLOR_STDERR="$COLOR_POLICY"
REPORT_REQUESTED=0

LOG_FILE="$CASE_DIR/main.log"
OUTPUT="$CASE_DIR/output.log"

trap progress_cleanup EXIT

if [[ "$MODE" == tee-failure ]]; then
    LOG_FILE=/dev/full
else
    : > "$LOG_FILE"
fi

if [[ "$MODE" == capture-failure ]]; then
    mkdir "$OUTPUT"
fi

fake_backend() {
    printf '%s' "$SG_PROGRESS_PID" > "$CASE_DIR/worker.pid"

    printf 'NATIVE-FIRST\n'

    if [[ "$MODE" != tee-failure ]]; then
        local observed=0

        for ((i=0; i<30; i++)); do
            if grep -Fxq 'NATIVE-FIRST' "$LOG_FILE"; then
                observed=1
                break
            fi
            sleep 0.02
        done

        (( observed == 1 )) || return 99

        : > "$CASE_DIR/live-log.ok"
    fi

    sleep 0.35

    printf 'NATIVE-LAST\n' >&2

    return "$NATIVE_RC"
}

if [[ "$MODE" == no-progress ]]; then
    run_logged "$OUTPUT" fake_backend
else
    run_logged --progress "AIDE test in corso..." \
        "$OUTPUT" fake_backend
fi

RC=$?

printf 'NATIVE_RC=%s\n' "$RC"

exit "$RC"
