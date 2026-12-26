#!/bin/bash

set -uo pipefail
umask 077

DEV="${1:?Percorso sorgente obbligatorio}"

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
    detail_begin
    detail_archive
    detail_summary
    detail_record
    debsecan_check
)

SED_ARGS=()

for name in "${FUNCTIONS[@]}"; do
    SED_ARGS+=(
        -e "/^${name}() {/,/^}/p"
    )
done

sed -n "${SED_ARGS[@]}" "$DEV" \
    > "$TEST_DIR/functions.sh" || exit 1

bash -n "$TEST_DIR/functions.sh" || exit 1

source "$TEST_DIR/functions.sh" || exit 1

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

python_helper() {
    local helper="$1"; shift
    local lib="${DEV%/*}/../lib/sysguard"
    if [[ "$helper" == sysguard-detail-store.py ]]; then
        /usr/bin/python3 -I "${DEV%/*}/../../../tests/reporting/sysguard-test-detail-fixture.py" "$CASE_DIR/evidence" "$lib" "$@"
    else
        /usr/bin/python3 -I "$lib/$helper" "$@"
    fi
}

mock_debsecan() {
    echo "scan" >> "$CASE_DIR/trace"

    if [[ "$SCENARIO" == "scan-error" ]]; then
        echo "Errore connessione debsecan simulato" >&2
        return 5
    fi

    echo "OUTPUT GREZZO DEBSECAN SIMULATO"
    return 0
}

write_ignore() {
    local destination="$1"
    local number="$2"
    local i

    for ((i=1; i<=number; i++)); do
        cat <<EOF
[WHITELIST-IGNORE]
CVE: CVE-2000-0001
Pacchetto: pacchetto-simulato-$i
Sorgente: sorgente-simulato
Versione: 1.0
Architettura: amd64
Repository: repository-simulato
Regola: 25
------------------------------------------------------------
EOF
    done >> "$destination"
}

mock_classifier() {
    local ignore_file="${5:-}"
    local count=0
    local details=0
    local rc=10

    echo "classifier" >> "$CASE_DIR/trace"

    if [[ "$#" != 5 ||
          "$1" != "--analyze" ||
          "$4" != "--ignore-output" ]]; then
        echo "Argomenti classificatore non validi."
        return 2
    fi

    printf '%s\n' "$ignore_file" > "$CASE_DIR/ignore-source"
    : > "$ignore_file" || return 2

    case "$SCENARIO" in

        clean)
            echo "REPORT: 0"
            echo "REVIEW: 0"
            echo "IGNORE: 0"
            return 0
            ;;

        classifier-error)
            echo "Errore classificatore simulato" >&2
            return 2
            ;;

        unexpected)
            echo "Codice classificatore inatteso"
            return 99
            ;;

        blocked)
            write_ignore "$ignore_file" 1
            echo "IGNORE bloccato dal classificatore"
            return 2
            ;;

        ignore-valid)
            count=1
            details=1
            ;;

        missing-count)
            echo "REPORT: 3"
            echo "REVIEW: 7"
            return 10
            ;;

        duplicate-count)
            echo "REPORT: 3"
            echo "REVIEW: 7"
            echo "IGNORE: 0"
            echo "IGNORE: 0"
            return 10
            ;;

        non-numeric)
            count="INVALID"
            ;;

        negative)
            count="-1"
            ;;

        missing-file)
            rm -- "$ignore_file"
            echo "REPORT: 3"
            echo "REVIEW: 7"
            echo "IGNORE: 1"
            return 10
            ;;

        empty-details)
            count=1
            ;;

        too-few)
            count=2
            details=1
            ;;

        too-many)
            count=1
            details=2
            ;;

        zero-nonempty)
            echo "Contenuto anomalo" > "$ignore_file"
            ;;

        awk-second-error|awk-second-invalid)
            count=1
            details=1
            ;;

    esac

    if (( details > 0 )); then
        write_ignore "$ignore_file" "$details" ||
            return 2
    fi

    echo "REPORT: 3"
    echo "REVIEW: 7"
    echo "IGNORE: $count"

    return "$rc"
}

awk() {
    if [[ "${1:-}" == *WHITELIST-IGNORE* ]]; then

        echo "awk-second" >> "$CASE_DIR/trace"

        case "$SCENARIO" in

            awk-second-error)
                echo "Errore secondo awk simulato" >&2
                return 2
                ;;

            awk-second-invalid)
                echo "DETTAGLI_NON_NUMERICI"
                return 0
                ;;

        esac

    else

        echo "awk-first" >> "$CASE_DIR/trace"

        case "$SCENARIO" in

            awk-first-error)
                echo "Errore primo awk simulato" >&2
                return 2
                ;;

            awk-first-invalid)
                echo "CONTATORE_NON_NUMERICO"
                return 0
                ;;

        esac

    fi

    /usr/bin/awk "$@"
}

run_case() (
    local scenario="$1"
    local expected="$2"
    local expected_details="$3"
    local expected_message="$4"

    local rc actual actual_details

    SCENARIO="$scenario"
    CASE_DIR="$TEST_DIR/$scenario"

    export TMPDIR="$CASE_DIR"

    LOG_FILE="$CASE_DIR/test.log"

    DEBSECAN="mock_debsecan"
    DEBSECAN_CLASSIFIER="mock_classifier"

    ERRORS=0
    WARNINGS=0
    CONTROLS_OK=0

    TMP_FILES=()
    REPLY=""

    : > "$LOG_FILE"
    : > "$CASE_DIR/trace"

    debsecan_check > "$CASE_DIR/terminal.log" 2>&1
    rc=$?

    actual="$CONTROLS_OK:$WARNINGS:$ERRORS"

    local ignore_archive
    ignore_archive="$(find "$CASE_DIR/evidence" -name debsecan-ignore.log -type f -print -quit)"
    if [[ -f "$CASE_DIR/ignore-source" ]]; then
        local ignore_source
        ignore_source="$(cat "$CASE_DIR/ignore-source")"
        if [[ -f "$ignore_source" ]]; then
            [[ -n "$ignore_archive" ]] && cmp -- "$ignore_source" "$ignore_archive" || exit 1
        else
            [[ -z "$ignore_archive" ]] || exit 1
        fi
    fi
    if [[ -n "$ignore_archive" && "$expected" != "0:0:1" ]]; then
        actual_details="$(/usr/bin/awk '
        /^\[WHITELIST-IGNORE\]$/ { count++ }
        END { print count+0 }
    ' "$ignore_archive")" || exit 1
    else
        actual_details=0
    fi
    if grep -Fxq '[WHITELIST-IGNORE]' "$LOG_FILE"; then
        echo "Dettagli IGNORE indebitamente nel log principale."
        exit 1
    fi

    printf 'Codice funzione: %s\n' "$rc"
    printf 'OK: %s\n' "$CONTROLS_OK"
    printf 'WARNING: %s\n' "$WARNINGS"
    printf 'ERROR: %s\n' "$ERRORS"
    printf "Dettagli IGNORE validi nell'archivio: %s\n" "$actual_details"

    if (( rc != 0 )); then
        echo "Codice funzione inatteso."
        exit 1
    fi

    if [[ "$actual" != "$expected" ]]; then
        echo "Contatori attesi:   $expected"
        echo "Contatori ricevuti: $actual"
        exit 1
    fi

    if [[ "$actual_details" != "$expected_details" ]]; then
        echo "Numero dettagli IGNORE inatteso."
        exit 1
    fi

    if [[ "$expected_details" != 0 && "$ERRORS" == 0 ]]; then
        if [[ ! -s "$DB_REPORT" ]] || ! grep -Eq '^[[:space:]]*IGNORE:[[:space:]]+[0-9]+[[:space:]]*$' "$DB_REPORT"; then
            echo "Snapshot classificatore non preservato dopo registrazione IGNORE."
            exit 1
        fi
    fi

    local message_file="$LOG_FILE"
    if [[ "$SCENARIO" == blocked ]]; then
        message_file="$(find "$CASE_DIR/evidence" -name debsecan-analysis.log -type f -print -quit)"
        grep -Fq "errore del classificatore" "$LOG_FILE" || exit 1
    fi
    if ! grep -Fq -- "$expected_message" "$message_file"; then
        echo "Messaggio atteso assente: $expected_message"
        exit 1
    fi

    if grep -Fxq '[WHITELIST-IGNORE]' \
        "$CASE_DIR/terminal.log"; then
        echo "Dettagli IGNORE indebitamente sul terminale."
        exit 1
    fi

    if [[ "$SCENARIO" == "scan-error" ]]; then

        if grep -Fxq 'classifier' "$CASE_DIR/trace"; then
            echo "Classificatore eseguito dopo errore scansione."
            exit 1
        fi

    else

        if ! grep -Fxq 'classifier' "$CASE_DIR/trace"; then
            echo "Classificatore non eseguito."
            exit 1
        fi

        local raw_archive
        raw_archive="$(find "$CASE_DIR/evidence" -name debsecan-raw.log -type f -print -quit)"
        if [[ -z "$raw_archive" ]] || ! grep -Fxq 'OUTPUT GREZZO DEBSECAN SIMULATO' "$raw_archive" ||
                grep -Fxq 'OUTPUT GREZZO DEBSECAN SIMULATO' "$LOG_FILE"; then
            echo "Output originale debsecan non conservato."
            exit 1
        fi

    fi

    case "$SCENARIO" in

        classifier-error|unexpected|blocked|scan-error)
            if grep -Eq '^awk-' "$CASE_DIR/trace"; then
                echo "AWK eseguito nonostante errore precedente."
                exit 1
            fi
            ;;

        awk-first-error|awk-first-invalid)
            if grep -Fxq 'awk-second' "$CASE_DIR/trace"; then
                echo "Secondo AWK indebitamente eseguito."
                exit 1
            fi
            ;;

    esac

    if [[ "$expected" == "0:0:1" ]]; then
        if grep -Eq '^\[OK\] debsecan:' \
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
    local expected_details="$5"
    local expected_message="$6"

    local dir="$TEST_DIR/$scenario"

    mkdir -- "$dir" || exit 1

    if run_case "$scenario" "$expected" \
        "$expected_details" "$expected_message" \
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
echo "SYSGUARD - NON REGRESSIONE DEBSECAN"
echo "============================================================"

# Gruppo A: funzionamento ordinario.

test_case A01 "Nessuna segnalazione" \
    clean "1:0:0" 0 \
    "nessuna segnalazione operativa rilevata"

test_case A02 "Segnalazioni operative" \
    warnings "0:1:0" 0 \
    "presenti segnalazioni da verificare"

test_case A03 "IGNORE simulato registrato nell archivio" \
    ignore-valid "0:1:0" 1 \
    "Dettagli IGNORE registrati nell'archivio"

# Gruppo B: errori dei programmi.

test_case B01 "Errore scansione debsecan" \
    scan-error "0:0:1" 0 \
    "errore durante la scansione"

test_case B02 "Errore classificatore" \
    classifier-error "0:0:1" 0 \
    "errore del classificatore"

test_case B03 "Codice classificatore inatteso" \
    unexpected "0:0:1" 0 \
    "codice 99"

test_case B04 "IGNORE bloccato dal classificatore" \
    blocked "0:0:1" 0 \
    "IGNORE bloccato dal classificatore"

# Gruppo C: contatori non validi.

test_case C01 "Contatore IGNORE assente" \
    missing-count "0:0:1" 0 \
    "Contatore IGNORE assente o non valido"

test_case C02 "Contatore IGNORE duplicato" \
    duplicate-count "0:0:1" 0 \
    "Contatore IGNORE assente o non valido"

test_case C03 "Contatore IGNORE non numerico" \
    non-numeric "0:0:1" 0 \
    "Contatore IGNORE assente o non valido"

test_case C04 "Contatore IGNORE negativo" \
    negative "0:0:1" 0 \
    "Contatore IGNORE assente o non valido"

# Gruppo D: coerenza dei dettagli IGNORE.

test_case D01 "File dettagli mancante" \
    missing-file "0:0:1" 0 \
    "File dettagli IGNORE non disponibile"

test_case D02 "File dettagli vuoto" \
    empty-details "0:0:1" 0 \
    "Incoerenza dettagli IGNORE"

test_case D03 "Dettagli insufficienti" \
    too-few "0:0:1" 0 \
    "Incoerenza dettagli IGNORE"

test_case D04 "Dettagli eccedenti" \
    too-many "0:0:1" 0 \
    "Incoerenza dettagli IGNORE"

test_case D05 "Contatore zero con contenuto anomalo" \
    zero-nonempty "0:0:1" 0 \
    "File dettagli IGNORE non vuoto"

# Gruppo E: errori operativi dei parser.

test_case E01 "Errore primo AWK" \
    awk-first-error "0:0:1" 0 \
    "Errore primo awk simulato"

test_case E02 "Errore secondo AWK" \
    awk-second-error "0:0:1" 0 \
    "Errore secondo awk simulato"

test_case E03 "Primo AWK restituisce valore anomalo" \
    awk-first-invalid "0:0:1" 0 \
    "Contatore IGNORE non numerico"

test_case E04 "Secondo AWK restituisce valore anomalo" \
    awk-second-invalid "0:0:1" 0 \
    "Contatore dettagli IGNORE non numerico"

echo "============================================================"
printf 'TEST SUPERATI: %d\n' "$PASSED"
printf 'TEST FALLITI:  %d\n' "$FAILED"
printf 'TEST TOTALI:   %d\n' "$((PASSED + FAILED))"
echo "============================================================"

if (( FAILED > 0 )); then
    exit 1
fi

exit 0
