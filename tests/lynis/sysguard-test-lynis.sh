#!/bin/bash

set -uo pipefail
umask 077

DEV="${1:?Percorso sorgente obbligatorio}"
VALIDATOR="${SYS_GUARD_VALIDATOR:?Percorso validatore obbligatorio}"

PASSED=0
FAILED=0

bash -n "$DEV" || exit 1

TEST_DIR="$(mktemp -d)" || exit 1

trap '
    if (( FAILED == 0 )); then
        rm -rf -- "$TEST_DIR"
    else
        printf "\nDiagnostica conservata in: %s\n" "$TEST_DIR"
    fi
' EXIT

FUNCTIONS=(
    timestamp
    logging_fatal
    log_only
    log
    title_console
    banner_line
    section_heading
    log_append
    log_display
    run_logged
    info
    ok
    warn
    error
    result_ok
    result_warning
    result_error
    new_temp
    lynis_check
)

SED_ARGS=()

for name in "${FUNCTIONS[@]}"; do
    SED_ARGS+=(
        -e "/^${name}() {/,/^}/p"
    )
done

sed -n "${SED_ARGS[@]}" "$DEV" \
    > "$TEST_DIR/functions.sh" || exit 1

cat "$VALIDATOR" \
    > "$TEST_DIR/validator.awk" || exit 1

bash -n "$TEST_DIR/functions.sh" || exit 1

source "$TEST_DIR/functions.sh" || exit 1
NORMALIZER="$(dirname "$(readlink -f -- "$DEV")")/../lib/sysguard/sysguard-lynis-log-normalize.py"
python_helper() {
    [[ "$1" == sysguard-lynis-log-normalize.py ]] || return 2
    shift
    /usr/bin/python3 -I "$NORMALIZER" "$@"
}

for name in "${FUNCTIONS[@]}"; do
    if ! declare -F "$name" >/dev/null; then
        echo "ERRORE: funzione mancante: $name"
        exit 1
    fi
done

check_program() {
    if declare -F "$1" >/dev/null || [[ -x "$1" ]]; then
        return 0
    fi

    result_error "Programma simulato non disponibile: $1"
    return 1
}

mock_lynis() {
    local now i

    now="$(date '+%Y-%m-%d %H:%M:%S')"

    {
        printf 'report_datetime_start=%s\n' "$now"
        printf 'lynis_version=3.1.7\n'

        for ((i=1; i<=WARNING_NUMBER; i++)); do
            printf 'warning[]=TEST-%04d|Warning simulato|-|-|\n' \
                "$((1000 + i))"
        done

        printf 'report_datetime_end=%s\n' "$now"
        printf 'hardening_index=95\n'
        printf 'tests_executed=AUTH-9282|BOOT-5122|\n'
        printf 'tests_skipped=\n'
        printf 'finish=true\n'

    } > "$LYNIS_REPORT" || return 1

    printf '\033[2COUTPUT GREZZO LYNIS SIMULATO\033[0C\n'
    printf '\033[31mWarning\033[0m\033[4C[ TEST ]\n' 
    echo "DIAGNOSTICA LYNIS SIMULATA" >&2

    return 0
}

mock_awk() {
    local line rc

    if [[ "${1:-}" == "-f" ]]; then

        /usr/bin/awk "$@" > "$CASE_DIR/validator-output"
        rc=$?

        printf 'validator:%s\n' "$rc" >> "$CASE_DIR/trace"

        if (( rc != 0 )); then
            return "$rc"
        fi

        while IFS= read -r line; do

            if [[ "$line" == "Warning: 0" ]]; then

                case "$SCENARIO" in
                    missing)
                        continue
                        ;;
                    malformed)
                        echo "Warning: INVALID"
                        continue
                        ;;
                    duplicate)
                        echo "Warning: 1"
                        ;;
                    mixed)
                        echo "Warning: INVALID"
                        ;;
                    leading-zero)
                        echo "Warning: 00"
                        continue
                        ;;
                    negative)
                        echo "Warning: -1"
                        continue
                        ;;
                    decimal)
                        echo "Warning: 1.5"
                        continue
                        ;;
                    leading-space)
                        echo "    Warning: 1"
                        ;;
                    leading-tab)
                        printf '\tWarning: 1\n'
                        ;;
                    space-colon)
                        echo "Warning : 1"
                        ;;
                esac

            fi

            printf '%s\n' "$line"

        done < "$CASE_DIR/validator-output"

        return 0

    fi

    printf 'parser\n' >> "$CASE_DIR/trace"

    case "$SCENARIO" in

        parser-invalid)
            echo "VALORE_NON_NUMERICO"
            return 0
            ;;

        parser-error)
            echo "Errore operativo AWK simulato" >&2
            return 2
            ;;

        *)
            /usr/bin/awk "$@"
            return $?
            ;;

    esac
}

run_case() (
    local scenario="$1"
    local expected="$2"
    local warning_number="$3"
    local rc actual

    SCENARIO="$scenario"
    WARNING_NUMBER="$warning_number"

    CASE_DIR="$TEST_DIR/$scenario"

    export TMPDIR="$CASE_DIR"

    LOG_FILE="$CASE_DIR/test.log"
    LYNIS_REPORT="$CASE_DIR/lynis-report.dat"
    LYNIS_VALIDATOR="$TEST_DIR/validator.awk"

    LYNIS="mock_lynis"
    AWK="mock_awk"

    ERRORS=0
    WARNINGS=0
    CONTROLS_OK=0

    TMP_FILES=()
    REPLY=""

    : > "$LOG_FILE"
    : > "$CASE_DIR/trace"

    lynis_check > "$CASE_DIR/terminal.log" 2>&1
    rc=$?

    printf 'Codice funzione: %s\n' "$rc"
    printf 'OK: %s\n' "$CONTROLS_OK"
    printf 'WARNING: %s\n' "$WARNINGS"
    printf 'ERROR: %s\n' "$ERRORS"

    actual="$CONTROLS_OK:$WARNINGS:$ERRORS"

    if (( rc != 0 )); then
        echo "Codice uscita funzione inatteso."
        exit 1
    fi

    if [[ "$actual" != "$expected" ]]; then
        echo "Atteso:   $expected"
        echo "Ricevuto: $actual"
        exit 1
    fi

    if ! grep -Fxq 'validator:0' "$CASE_DIR/trace"; then
        echo "Validatore reale non completato correttamente."
        exit 1
    fi

    if ! grep -Fxq 'parser' "$CASE_DIR/trace"; then
        echo "Parser warning non eseguito."
        exit 1
    fi

    if ! grep -Fxq '  OUTPUT GREZZO LYNIS SIMULATO' "$LOG_FILE" ||
       ! grep -Fxq 'Warning    [ TEST ]' "$LOG_FILE" ||
       grep -Fq $'\033' "$LOG_FILE" ||
       ! grep -Fxq 'DIAGNOSTICA LYNIS SIMULATA' "$LOG_FILE"; then
        echo "Output originale Lynis non conservato."
        exit 1
    fi

    if [[ "$expected" == "0:0:1" ]]; then

        if ! grep -Eq '^\[ERROR\].*([Ww]arning|AWK|awk)' \
            "$CASE_DIR/terminal.log"; then
            echo "Diagnostica warning non identificata."
            exit 1
        fi

        if grep -Eq '^\[OK\] Lynis completato' \
            "$CASE_DIR/terminal.log"; then
            echo "Falso risultato positivo rilevato."
            exit 1
        fi

    fi

    exit 0
)

test_case() {
    local id="$1"
    local description="$2"
    local scenario="$3"
    local expected="$4"
    local warning_number="$5"

    local dir="$TEST_DIR/$scenario"

    mkdir -- "$dir" || exit 1

    if run_case "$scenario" "$expected" "$warning_number" \
        > "$dir/result.log" 2>&1; then

        printf '[PASS] %-4s %s\n' "$id" "$description"
        ((PASSED += 1))

    else

        printf '[FAIL] %-4s %s\n' "$id" "$description"
        ((FAILED += 1))

        cat "$dir/result.log"

        if [[ -f "$dir/terminal.log" ]]; then
            echo "--- Output terminale ---"
            cat "$dir/terminal.log"
        fi

        if [[ -f "$dir/test.log" ]]; then
            echo "--- Log diagnostico ---"
            cat "$dir/test.log"
        fi

    fi
}

echo "============================================================"
echo "SYSGUARD - SUITE DI NON REGRESSIONE LYNIS"
echo "============================================================"

# Gruppo A: anomalie del contatore.

test_case A01 "Contatore assente" \
    missing "0:0:1" 0

test_case A02 "Contatore non valido" \
    malformed "0:0:1" 0

test_case A03 "Contatore duplicato" \
    duplicate "0:0:1" 0

test_case A04 "Output parser non numerico" \
    parser-invalid "0:0:1" 0

test_case A05 "Errore operativo AWK" \
    parser-error "0:0:1" 0

test_case A06 "Contatore valido e non valido insieme" \
    mixed "0:0:1" 0

# Gruppo B: contatori validi.

test_case B01 "Contatore zero" \
    valid-zero "1:0:0" 0

test_case B02 "Contatore uno" \
    valid-one "0:1:0" 1

test_case B03 "Contatore 125" \
    valid-125 "0:1:0" 125

# Gruppo C: formati numerici non validi.

test_case C01 "Zeri iniziali" \
    leading-zero "0:0:1" 0

test_case C02 "Contatore negativo" \
    negative "0:0:1" 0

test_case C03 "Contatore decimale" \
    decimal "0:0:1" 0

# Gruppo D: anomalie di spaziatura.

test_case D01 "Contatore con spazi iniziali" \
    leading-space "0:0:1" 0

test_case D02 "Contatore con tabulazione iniziale" \
    leading-tab "0:0:1" 0

test_case D03 "Contatore con spazio prima dei due punti" \
    space-colon "0:0:1" 0

echo "============================================================"
printf 'TEST SUPERATI: %d\n' "$PASSED"
printf 'TEST FALLITI:  %d\n' "$FAILED"
printf 'TEST TOTALI:   %d\n' "$((PASSED + FAILED))"
echo "============================================================"

if (( FAILED > 0 )); then
    exit 1
fi

exit 0
