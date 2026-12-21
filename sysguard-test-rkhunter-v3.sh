#!/bin/bash
# SYSGuard v2.1 - suite offline Rkhunter
# Uso: bash sysguard-test-rkhunter.sh [SYSGuard_DEV]
set -uo pipefail
umask 077
DEV="${1:-/usr/local/bin/sysguard-v2}"
PASSED=0 FAILED=0
bash -n "$DEV" || exit 2
TEST_DIR="$(mktemp -d)" || exit 2
trap '
    if (( FAILED == 0 )); then
        rm -rf -- "$TEST_DIR"
    else
        printf "\nDiagnostica conservata in: %s\n" "$TEST_DIR"
    fi
' EXIT
FUNCTIONS=(timestamp logging_fatal log_only log title_console banner_line section_heading log_append run_logged
           info ok warn error result_ok result_warning result_error
           new_temp confirm rkhunter_check rkhunter_propupd)
SED_ARGS=()
for name in "${FUNCTIONS[@]}"; do
    SED_ARGS+=(-e "/^${name}() {/,/^}/p")
done
sed -n "${SED_ARGS[@]}" "$DEV" > "$TEST_DIR/functions.sh" || exit 2
bash -n "$TEST_DIR/functions.sh" || exit 2
source "$TEST_DIR/functions.sh" || exit 2
for name in "${FUNCTIONS[@]}"; do
    if ! declare -F "$name" >/dev/null; then
        echo "Funzione mancante: $name" >&2
        exit 2
    fi
done

check_program() {
    if [[ "$SCENARIO" == missing-* ]]; then
        result_error "$2 non disponibile (simulazione)."
        return 1
    fi
    if declare -F "$1" >/dev/null; then return 0; fi
    result_error "Programma simulato non disponibile: $1"
    return 1
}

mktemp() {
    if [[ "$SCENARIO" == temp-* ]]; then
        echo "Errore mktemp simulato" >&2
        return 1
    fi
    /usr/bin/mktemp "$@"
}

mock_rkhunter() {
    printf '%s\n' "$*" >> "$CASE_DIR/invocations"
    case "$1" in
        --check)
            [[ "$#" == 9 && "${*:1:8}" == "--check --sk --rwo --nocolors --lang en --appendlog --logfile" ]] || return 99
            local file="$9" ret=0 count=0 logcount=0
            [[ -f "$file" && ! -s "$file" ]] || return 99
            case "$SCENARIO" in
                new-*) ;;
                *)
                    echo "OUTPUT RKHUNTER SIMULATO"
                    echo "DIAGNOSTICA RKHUNTER SIMULATA" >&2
                    ;;
            esac
            case "$SCENARIO" in
                warnings) count=2; logcount=2 ;;
                check-error) return 5 ;;
                new-rc1) count=3; logcount=3; ret=1 ;;
                new-empty-warning) ret=1 ;;
                new-truncated|new-duplicate|new-fatal|new-unexpected|new-after-end) count=1; logcount=1; ret=1 ;;
                new-discordant) count=1; logcount=2; ret=1 ;;
                new-log-only) count=0; logcount=1; ret=1 ;;
                new-no-log) count=1; ret=1 ;;
                new-rc0-truncated) ;;
                new-rc0-fatal) ;;
                new-rc0-log-only) logcount=1 ;;
                new-no-summary) count=1; logcount=1; ret=1 ;;
            esac
            for ((i=1;i<=count;i++)); do
                echo "Warning: controllo $i"
            done
            if [[ "$SCENARIO" == new-rc1 ]]; then
                echo "         Error from '/usr/bin/stat' command when checking '/sbin/init'"
            fi
            if [[ "$SCENARIO" == new-unexpected ]]; then
                echo "Invalid configuration or operation"
            fi
            [[ "$SCENARIO" != new-no-log ]] || return "$ret"
            for ((i=1;i<=logcount;i++)); do
                printf '[18:49:22] Warning: controllo %d\n' "$i" >> "$file"
            done
            if [[ "$SCENARIO" == new-rc1 ]]; then
                echo "[18:49:22]          Error from '/usr/bin/stat' command when checking '/sbin/init'" >> "$file"
            fi
            [[ "$SCENARIO" != new-fatal && "$SCENARIO" != new-rc0-fatal ]] || echo '[18:49:22] Error: fatal failure' >> "$file"
            [[ "$SCENARIO" == new-no-summary ]] || echo '[18:49:47] System checks summary' >> "$file"
            [[ "$SCENARIO" != new-duplicate ]] || echo '[18:49:47] System checks summary' >> "$file"
            {
                echo '[18:49:47] ====================='
                echo '[18:49:48] The system checks took: 1 minute and 36 seconds'
                if [[ "$SCENARIO" != new-truncated && "$SCENARIO" != new-rc0-truncated ]]; then
                    echo '[18:49:48] Info: End date is Sat Dec 19 18:49:48 UTC 2026'
                fi
                [[ "$SCENARIO" != new-after-end ]] || echo '[18:49:49] extra data'
            } >> "$file"
            return "$ret"
            ;;
        --propupd)
            [[ "$#" == 1 ]] || return 99
            echo "OUTPUT RKHUNTER SIMULATO"
            echo "DIAGNOSTICA RKHUNTER SIMULATA" >&2
            if [[ "$SCENARIO" == prop-error ]]; then return 5; fi
            ;;
        *)
            return 99
            ;;
    esac
    return 0
}

grep() {
    if [[ "${1:-}" == -Eci && "${2:-}" == '^[[:space:]]*warning:' ]]; then
        echo "grep" >> "$CASE_DIR/trace"
        case "$SCENARIO" in
            grep-error)
                echo "Errore grep simulato" >&2
                return 2
                ;;
            grep-invalid)
                echo "NON_NUMERICO"
                return 0
                ;;
        esac
    fi
    /usr/bin/grep "$@"
}

run_case() (
    local scenario="$1" mode="$2" response="$3" expected="$4"
    local expected_calls="$5" message="$6"
    local rc calls

    SCENARIO="$scenario"
    CASE_DIR="$TEST_DIR/$scenario"
    export TMPDIR="$CASE_DIR"
    LOG_FILE="$CASE_DIR/test.log"
    RKHUNTER="mock_rkhunter"
    ERRORS=0 WARNINGS=0 CONTROLS_OK=0
    TMP_FILES=()
    REPLY=""
    : > "$LOG_FILE"
    : > "$CASE_DIR/invocations"
    : > "$CASE_DIR/trace"

    if [[ "$mode" == check ]]; then
        rkhunter_check > "$CASE_DIR/terminal.log" 2>&1
        rc=$?
    elif [[ "$response" == EOF ]]; then
        rkhunter_propupd </dev/null > "$CASE_DIR/terminal.log" 2>&1
        rc=$?
    else
        rkhunter_propupd <<< "$response" > "$CASE_DIR/terminal.log" 2>&1
        rc=$?
    fi

    calls="$(wc -l < "$CASE_DIR/invocations")"
    printf 'Codice funzione: %s\nOK: %s\nWARNING: %s\nERROR: %s\nInvocazioni: %s\n' \
        "$rc" "$CONTROLS_OK" "$WARNINGS" "$ERRORS" "$calls"

    [[ "$rc" == 0 && "$CONTROLS_OK:$WARNINGS:$ERRORS" == "$expected" &&
       "$calls" == "$expected_calls" ]] || exit 1

    /usr/bin/grep -Fq -- "$message" "$LOG_FILE" || {
        printf 'Messaggio atteso mancante: %s\n' "$message"
        exit 1
    }

    if [[ "$calls" == 1 && "$scenario" != new-* ]]; then
        /usr/bin/grep -Fxq 'OUTPUT RKHUNTER SIMULATO' "$LOG_FILE" || exit 1
        /usr/bin/grep -Fxq 'DIAGNOSTICA RKHUNTER SIMULATA' "$LOG_FILE" || exit 1
        if [[ "$mode" == check ]]; then
            /usr/bin/grep -Fq -- '--check --sk --rwo --nocolors --lang en --appendlog --logfile ' "$CASE_DIR/invocations" || exit 1
            if /usr/bin/grep -Fxq 'OUTPUT RKHUNTER SIMULATO' "$CASE_DIR/terminal.log"; then
                echo "Output grezzo check indebitamente sul terminale."
                exit 1
            fi
        else
            /usr/bin/grep -Fxq -- '--propupd' "$CASE_DIR/invocations" || exit 1
            /usr/bin/grep -Fxq 'OUTPUT RKHUNTER SIMULATO' "$CASE_DIR/terminal.log" || exit 1
        fi
    fi

    if [[ "$mode" == check ]]; then
        case "$scenario" in
            check-error|missing-check|temp-check)
                [[ ! -s "$CASE_DIR/trace" ]] || exit 1 ;;
            *)
                /usr/bin/grep -Fxq grep "$CASE_DIR/trace" || exit 1 ;;
        esac
    fi
    if [[ "$scenario" == grep-error ]]; then
        /usr/bin/grep -Fq 'Errore grep simulato' "$LOG_FILE" || exit 1
    fi
    if [[ "$mode" == prop && "$scenario" != missing-prop ]]; then
        /usr/bin/grep -Fq '[PROMPT]' "$LOG_FILE" || exit 1
        case "$scenario" in
            prop-no|prop-eof|prop-invalid)
                /usr/bin/grep -Fq '[RISPOSTA] RIFIUTATA' "$LOG_FILE" || exit 1 ;;
            *)
                /usr/bin/grep -Fq '[RISPOSTA] CONFERMATA' "$LOG_FILE" || exit 1 ;;
        esac
    fi

    if [[ "$mode" == check && "$calls" == 1 ]]; then
        [[ "${#TMP_FILES[@]}" == 2 ]] || exit 1
        for f in "${TMP_FILES[@]}"; do
            [[ -f "$f" && "$f" == "$CASE_DIR/"* ]] || exit 1
        done
    fi
    exit 0
)

test_case() {
    local id="$1" label="$2" scenario="$3"
    shift 3
    local dir="$TEST_DIR/$scenario"
    mkdir -- "$dir" || exit 2
    if run_case "$scenario" "$@" > "$dir/result.log" 2>&1; then
        printf '[PASS] %-4s %s\n' "$id" "$label"
        ((PASSED+=1))
    else
        printf '[FAIL] %-4s %s\n' "$id" "$label"
        ((FAILED+=1))
        for file in result.log terminal.log test.log; do
            if [[ -f "$dir/$file" ]]; then
                echo "--- $file ---"
                cat "$dir/$file"
            fi
        done
    fi
}

echo "============================================================"
echo "SYSGUARD - NON REGRESSIONE RKHUNTER"
echo "============================================================"
test_case A01 "Check senza warning" clean check "" 1:0:0 1 "nessun warning rilevato"
test_case A02 "Check con due warning" warnings check "" 0:1:0 1 "rilevati 2 messaggi"
test_case A03 "Errore rkhunter, grep non eseguito" check-error check "" 0:0:1 1 "terminato con codice 5"
test_case A04 "Errore grep" grep-error check "" 0:0:1 1 "Analisi output rkhunter fallita"
test_case A05 "Contatore non numerico" grep-invalid check "" 0:0:1 1 "Contatore warning rkhunter non valido"
test_case A06 "Programma assente" missing-check check "" 0:0:1 0 "non disponibile"
test_case A07 "Errore file temporaneo" temp-check check "" 0:0:1 0 "Creazione file temporaneo fallita"
test_case C01 "rc1, tre warning, log completo anche con dettaglio stat" new-rc1 check "" 0:1:0 1 "rilevati 3 messaggi"
test_case C02 "rc1 senza warning" new-empty-warning check "" 0:0:1 1 "senza warning verificabili"
test_case C03 "rc1, log troncato" new-truncated check "" 0:0:1 1 "log incompleto"
test_case C04 "rc1, due riepiloghi" new-duplicate check "" 0:0:1 1 "log incompleto"
test_case C05 "rc1, errore esplicito" new-fatal check "" 0:0:1 1 "log incompleto"
test_case C06 "rc1, diagnostica estranea ai warning" new-unexpected check "" 0:0:1 1 "output non riconosciuto"
test_case C07 "rc1, dati dopo la fine del log" new-after-end check "" 0:0:1 1 "log incompleto"
test_case C08 "rc1, discordanza conteggi" new-discordant check "" 0:0:1 1 "discordanti"
test_case C09 "rc1, warning solo nel log" new-log-only check "" 0:0:1 1 "discordanti"
test_case C10 "rc1, log vuoto" new-no-log check "" 0:0:1 1 "log incompleto"
test_case C11 "rc0, log troncato" new-rc0-truncated check "" 0:0:1 1 "log incompleto"
test_case C12 "rc0, errore esplicito" new-rc0-fatal check "" 0:0:1 1 "log incompleto"
test_case C13 "rc0, warning solo nel log" new-rc0-log-only check "" 0:0:1 1 "discordanti"
test_case C14 "rc1, riepilogo mancante" new-no-summary check "" 0:0:1 1 "log incompleto"

test_case B01 "Propupd confermato" prop-yes prop s 1:0:0 1 "Database proprietà rkhunter aggiornato"
test_case B02 "Propupd rifiutato" prop-no prop n 0:0:0 0 "Operazione annullata"
test_case B03 "Propupd rifiutato per EOF" prop-eof prop EOF 0:0:0 0 "Operazione annullata"
test_case B04 "Propupd fallito" prop-error prop s 0:0:1 1 "Aggiornamento proprietà rkhunter fallito"
test_case B05 "Risposta non valida" prop-invalid prop forse 0:0:0 0 "Operazione annullata"
test_case B06 "Propupd programma assente" missing-prop prop s 0:0:1 0 "non disponibile"
test_case B07 "Propupd errore file temporaneo" temp-prop prop s 0:0:1 0 "Creazione file temporaneo fallita"

echo "============================================================"
printf 'TEST SUPERATI: %d\nTEST FALLITI:  %d\nTEST TOTALI:   %d\n' "$PASSED" "$FAILED" "$((PASSED+FAILED))"
echo "============================================================"
if (( FAILED > 0 )); then exit 1; fi
exit 0
