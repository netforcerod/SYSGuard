#!/bin/bash
# Test isolati dei codici di uscita CLI SYSGuard.
set -uo pipefail
umask 077
DEV="${1:-/usr/local/bin/sysguard-v2}"
DIR="$(mktemp -d)" || exit 2
PASSED=0 FAILED=0
trap '
    if (( FAILED == 0 )); then rm -rf -- "$DIR"
    else printf "Diagnostica conservata in: %s\n" "$DIR"; fi
' EXIT
if [[ -r "$DEV" ]]; then
    cat -- "$DEV" > "$DIR/source" || exit 2
else
    sudo cat -- "$DEV" > "$DIR/source" || exit 2
fi
bash -n "$DIR/source" || exit 2
sed -n -e '/^main() {/,/^}/p' \
       -e '/^aide_route() {/,/^}/p' \
       -e '/^cleanup() {/,/^}/p' \
       -e '/^timestamp() {/,/^}/p' "$DIR/source" > "$DIR/functions"
bash -n "$DIR/functions" || exit 2
source "$DIR/functions"
for name in main cleanup timestamp; do
    declare -F "$name" >/dev/null || { echo "Funzione assente: $name"; exit 2; }
done
usage() { echo usage >> "$TRACE"; }
python_helper() { [[ "$1" == sysguard-audit-plan.py && "$2" == --validate ]]; }
load_audit_plan() { :; }
require_root() {
    echo root >> "$TRACE"
    if [[ "$STATE" == denied ]]; then exit 1; fi
}
acquire_lock() {
    echo acquire_lock >> "$TRACE"
    if [[ "$STATE" == busy ]]; then return 1; fi
    return 0
}
init_log() {
    echo init_log >> "$TRACE"
    : > "$LOG_FILE"
    if [[ "$FAULT" == cleanup ]]; then
        TMP_FILES+=("$PWD/blocked")
        echo test > "$PWD/blocked"
    fi
}
rm() {
    if [[ "${FAULT:-}" == cleanup && "${@: -1}" == "$PWD/blocked" ]]; then
        echo "rm simulato fallito" >&2
        return 1
    fi
    /usr/bin/rm "$@"
}
simulate() {
    echo "$1" >> "$TRACE"
    case "$STATE" in
        ok) CONTROLS_OK=1 ;;
        feedwarn) CONTROLS_OK=1; FEED_WARNINGS=1 ;;
        warning) WARNINGS=1 ;;
        error) ERRORS=1 ;;
        both) WARNINGS=1; ERRORS=1 ;;
        canceled) ;;
    esac
    return 0
}
full_check() { simulate full_check; }
offline_check() { simulate offline_check; }
aide_init() { simulate aide_init; }
aide_update() { simulate aide_update; }
aide_compare() { simulate aide_compare; }
aide_promote() { simulate aide_promote; }
rkhunter_propupd() { simulate rkhunter_propupd; }
rkhunter_check() { simulate rkhunter_check; }
debsecan_check() { simulate debsecan_check; }
lynis_check() { simulate lynis_check; }
summary() { echo summary >> "$TRACE"; }
module_dispatch() { shift 3; "$@"; }
vulnerability_dispatch() { debsecan_check; }
online_report_audit() { shift; vulnerability_dispatch "$@"; summary; }
single_report_audit() { shift 2; module_dispatch "$@"; summary; }
preflight_report_failure() { summary; }

test_case() {
    local id="$1" label="$2" mode="$3" state="$4" fault="$5" expect="$6" dispatch="$7"
    local case_dir="$DIR/$id" rc valid=1
    mkdir -- "$case_dir" || exit 2
    (
        cd -- "$case_dir" || exit 99
        STATE="$state" FAULT="$fault" TRACE="$case_dir/trace"
        LOG_FILE="$case_dir/log"
        ERRORS=0 WARNINGS=0 CONTROLS_OK=0 SKIPPED=0 FEED_WARNINGS=0 TMP_FILES=()
        : > "$TRACE"
        if [[ "$mode" == DEFAULT ]]; then main; else main "$mode"; fi
        exit "$?"
    ) > "$case_dir/terminal" 2>&1
    rc=$?
    [[ "$rc" == "$expect" ]] || valid=0
    grep -Fxq -- "$dispatch" "$case_dir/trace" || valid=0
    if [[ "$dispatch" == usage ]]; then
        if grep -Eq '^(root|acquire_lock|init_log)$' "$case_dir/trace"; then valid=0; fi
    elif [[ "$state" == denied ]]; then
        if grep -Eq '^(acquire_lock|init_log)$' "$case_dir/trace"; then valid=0; fi
    elif [[ "$state" == busy ]]; then
        if grep -Fxq init_log "$case_dir/trace"; then valid=0; fi
    else
        grep -Fxq root "$case_dir/trace" || valid=0
        grep -Fxq init_log "$case_dir/trace" || valid=0
        grep -Fxq acquire_lock "$case_dir/trace" || valid=0
        [[ "$(sed -n '1,3p' "$case_dir/trace")" == $'root\nacquire_lock\ninit_log' ]] || valid=0
    fi
    if [[ "$fault" == cleanup ]]; then
        grep -Fq "Pulizia file temporaneo fallita" "$case_dir/terminal" || valid=0
        grep -Fq "Pulizia file temporaneo fallita" "$case_dir/log" || valid=0
    fi
    if (( valid )); then
        printf '[PASS] %s  %s\n' "$id" "$label"
        ((PASSED+=1))
    else
        printf '[FAIL] %s  %s (atteso %s, ottenuto %s)\n' "$id" "$label" "$expect" "$rc"
        cat "$case_dir/trace" "$case_dir/terminal"
        ((FAILED+=1))
    fi
}
echo "============================================================"
echo "SYSGUARD - NON REGRESSIONE CODICI USCITA"
echo "============================================================"
test_case F01 "Avviso attendibilita feed" --oval feedwarn none 10 debsecan_check
test_case A01 "Check OK" --check ok none 0 full_check
test_case A02 "Check WARNING" --check warning none 10 full_check
test_case A03 "Check ERROR" --check error none 1 full_check
test_case A04 "ERROR prevale su WARNING" --check both none 1 full_check
test_case A05 "Offline WARNING" --offline warning none 10 offline_check
test_case A06 "Debsecan WARNING" --debsecan warning none 10 debsecan_check
test_case A07 "Lynis ERROR" --lynis error none 1 lynis_check
test_case A08 "Rkhunter OK" --rkhunter ok none 0 rkhunter_check
test_case B01 "AIDE init ERROR" --init error none 1 aide_init
test_case B02 "AIDE update OK" --update ok none 0 aide_update
test_case B03 "AIDE compare WARNING" --compare warning none 10 aide_compare
test_case B04 "AIDE promote annullato" --promote canceled none 0 aide_promote
test_case B05 "Rkhunter propupd ERROR" --rkhunter-propupd error none 1 rkhunter_propupd
test_case C01 "Help esplicito" --help ok none 0 usage
test_case C02 "Help predefinito" DEFAULT ok none 0 usage
test_case C03 "Opzione sconosciuta" --unknown ok none 2 usage
test_case C04 "Privilegi mancanti" --check denied none 1 root
test_case C05 "Lock occupato prima di init_log" --check busy none 1 acquire_lock
test_case D01 "Cleanup fallito dopo OK" --check ok cleanup 1 full_check
test_case D02 "Cleanup fallito dopo WARNING" --check warning cleanup 1 full_check
test_case D03 "Cleanup fallito dopo ERROR" --check error cleanup 1 full_check
echo "============================================================"
printf 'TEST SUPERATI: %d\nTEST FALLITI:  %d\nTEST TOTALI:   %d\n' "$PASSED" "$FAILED" "$((PASSED+FAILED))"
echo "============================================================"
if (( FAILED > 0 )); then exit 1; fi
exit 0
