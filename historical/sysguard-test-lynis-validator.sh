#!/bin/bash

set -uo pipefail
umask 077

VALIDATOR="${SYS_GUARD_VALIDATOR:?Percorso validatore obbligatorio}"
REPORT="/var/log/lynis-report.dat"

export LC_ALL=C

PASSED=0
FAILED=0


TEST_DIR="$(mktemp -d)" || exit 1

trap '
    if (( FAILED == 0 )); then
        rm -rf -- "$TEST_DIR"
    else
        printf "\nDiagnostica conservata in: %s\n" "$TEST_DIR"
    fi
' EXIT

cat "$VALIDATOR" > "$TEST_DIR/validator.awk" ||
    exit 1


BASE="$TEST_DIR/base-report.dat"

cat > "$BASE" <<'REPORT_DATA'
report_datetime_start=2024-03-01 10:00:00
lynis_version=3.1.7
warning[]=TIME-3185|Warning simulato|-|-|
suggestion[]=AUTH-9282|Suggerimento simulato|-|-|
report_datetime_end=2024-03-02 10:00:00
hardening_index=95
tests_executed=AUTH-9282|BOOT-5122|
tests_skipped=KRB5-1040|
finish=true
REPORT_DATA

run_test() {
    local id="$1"
    local description="$2"
    local expected="$3"
    local candidate="$4"
    local pattern="${5:-}"

    local output="$TEST_DIR/$id.log"
    local rc
    local valid=1

    /usr/bin/awk \
        -f "$TEST_DIR/validator.awk" \
        "$candidate" > "$output" 2>&1

    rc=$?

    if [[ "$rc" != "$expected" ]]; then
        valid=0
    fi

    if [[ -n "$pattern" ]]; then
        if ! grep -Fq -- "$pattern" "$output"; then
            valid=0
        fi
    fi

    if (( expected == 0 )); then
        if ! grep -Fxq '[OK] Struttura report valida.' "$output"; then
            valid=0
        fi
    else
        if grep -Fxq '[OK] Struttura report valida.' "$output"; then
            valid=0
        fi
    fi

    if (( valid == 1 )); then

        printf '[PASS] %-4s %s\n' "$id" "$description"
        ((PASSED += 1))

    else

        printf '[FAIL] %-4s %s\n' "$id" "$description"
        ((FAILED += 1))

        printf '  Codice atteso:   %s\n' "$expected"
        printf '  Codice ottenuto: %s\n' "$rc"
        printf '  Stringa attesa:  %s\n' "$pattern"

        cat "$output"

    fi

    return 0
}

test_edit() {
    local id="$1"
    local description="$2"
    local expected="$3"
    local expression="$4"
    local pattern="${5:-}"

    local candidate="$TEST_DIR/$id.dat"

    if ! sed -e "$expression" "$BASE" > "$candidate"; then
        printf '[FAIL] %-4s Preparazione scenario fallita.\n' "$id"
        ((FAILED += 1))
        return 0
    fi

    run_test "$id" "$description" \
        "$expected" "$candidate" "$pattern"
}

echo "============================================================"
echo "SYSGUARD - NON REGRESSIONE VALIDATORE LYNIS AWK"
echo "============================================================"

# Gruppo V: report validi.

echo "[SKIP] V01 Report reale non disponibile nell’ambiente isolato"

run_test V02 "Report sintetico valido" \
    0 "$BASE" "Test eseguiti: 2"

# Gruppo S: struttura del report.

test_edit S01 "Marcatore finish mancante" \
    10 '/^finish=/d' \
    "Campo assente o duplicato: finish"

test_edit S02 "Campo obbligatorio duplicato" \
    10 '/^hardening_index=/p' \
    "Campo assente o duplicato: hardening_index"

test_edit S03 "Dati successivi a finish" \
    10 '$a unexpected_data=true' \
    "Report non completato."

test_edit S04 "Marcatore finish=false" \
    10 's/^finish=true$/finish=false/' \
    "Report non completato."

test_edit S05 "Marcatore finish duplicato" \
    10 '/^finish=/p' \
    "Campo assente o duplicato: finish"

# Gruppo H: hardening index.

test_edit H01 "Hardening index minimo" \
    0 's/^hardening_index=.*/hardening_index=0/' \
    "Hardening index: 0/100"

test_edit H02 "Hardening index massimo" \
    0 's/^hardening_index=.*/hardening_index=100/' \
    "Hardening index: 100/100"

test_edit H03 "Hardening index negativo" \
    10 's/^hardening_index=.*/hardening_index=-1/' \
    "Hardening index non valido."

test_edit H04 "Hardening index superiore a 100" \
    10 's/^hardening_index=.*/hardening_index=101/' \
    "Hardening index non valido."

test_edit H05 "Hardening index non numerico" \
    10 's/^hardening_index=.*/hardening_index=abc/' \
    "Hardening index non valido."

# Gruppo T: identificativi dei test.

test_edit T01 "Identificativo eseguito non valido" \
    10 's/AUTH-9282|BOOT-5122|/INVALID|BOOT-5122|/' \
    "Identificativo non valido in tests_executed"

test_edit T02 "Separatore intermedio anomalo" \
    10 's/AUTH-9282|BOOT-5122|/AUTH-9282||BOOT-5122|/' \
    "Elemento vuoto in tests_executed"

test_edit T03 "Nessun test eseguito" \
    10 's/^tests_executed=.*/tests_executed=/' \
    "Nessun test eseguito."

test_edit T04 "Nessun test saltato" \
    0 's/^tests_skipped=.*/tests_skipped=/' \
    "Test saltati: 0"

test_edit T05 "Identificativo saltato non valido" \
    10 's/^tests_skipped=.*/tests_skipped=INVALID|/' \
    "Identificativo non valido in tests_skipped"

# Gruppo D: date e orari.

test_edit D01 "Formato data non valido" \
    10 's/^report_datetime_start=.*/report_datetime_start=INVALID/' \
    "Data iniziale non valida."

test_edit D02 "Date cronologicamente invertite" \
    10 's/^report_datetime_end=.*/report_datetime_end=2024-02-28 10:00:00/' \
    "Data finale precedente alla data iniziale."

test_edit D03 "Anno non bisestile" \
    10 's/^report_datetime_start=.*/report_datetime_start=2023-02-29 10:00:00/' \
    "Data iniziale non valida."

test_edit D04 "Anno bisestile" \
    0 's/^report_datetime_start=.*/report_datetime_start=2024-02-29 10:00:00/'

test_edit D05 "Anno secolare non bisestile" \
    10 's/^report_datetime_start=.*/report_datetime_start=1900-02-29 10:00:00/' \
    "Data iniziale non valida."

test_edit D06 "Anno secolare bisestile" \
    0 's/^report_datetime_start=.*/report_datetime_start=2000-02-29 10:00:00/'

test_edit D07 "Ora non valida" \
    10 's/^report_datetime_start=.*/report_datetime_start=2024-03-01 24:00:00/' \
    "Data iniziale non valida."

test_edit D08 "Minuti non validi" \
    10 's/^report_datetime_start=.*/report_datetime_start=2024-03-01 10:60:00/' \
    "Data iniziale non valida."

test_edit D09 "Secondi non validi" \
    10 's/^report_datetime_start=.*/report_datetime_start=2024-03-01 10:00:60/' \
    "Data iniziale non valida."

test_edit D10 "Giorno non valido per il mese" \
    10 's/^report_datetime_start=.*/report_datetime_start=2023-04-31 10:00:00/' \
    "Data iniziale non valida."

test_edit D11 "Mese superiore al massimo" \
    10 's/^report_datetime_start=.*/report_datetime_start=2023-13-01 10:00:00/' \
    "Data iniziale non valida."

test_edit D12 "Mese zero" \
    10 's/^report_datetime_start=.*/report_datetime_start=2023-00-01 10:00:00/' \
    "Data iniziale non valida."

test_edit D13 "Giorno zero" \
    10 's/^report_datetime_start=.*/report_datetime_start=2023-01-00 10:00:00/' \
    "Data iniziale non valida."

test_edit D14 "Anno 0000" \
    10 's/^report_datetime_start=.*/report_datetime_start=0000-01-01 10:00:00/' \
    "Data iniziale non valida."

test_edit D15 "Orari validi ai limiti consentiti" \
    0 's/^report_datetime_start=.*/report_datetime_start=2024-03-01 00:00:00/;s/^report_datetime_end=.*/report_datetime_end=2024-03-02 23:59:59/'

# Gruppo W: warning, suggerimenti e versione.

test_edit W01 "Warning completamente vuoto" \
    10 's/^warning\[\]=.*/warning[]=/' \
    "Warning vuoto."

test_edit W02 "Warning contenente soltanto spazi" \
    10 's/^warning\[\]=.*/warning[]=   /' \
    "Warning vuoto."

test_edit W03 "Suggerimento completamente vuoto" \
    10 's/^suggestion\[\]=.*/suggestion[]=/' \
    "Suggerimento vuoto."

test_edit W04 "Suggerimento contenente soltanto spazi" \
    10 's/^suggestion\[\]=.*/suggestion[]=   /' \
    "Suggerimento vuoto."

test_edit W05 "Report senza warning" \
    0 '/^warning\[\]=/d' \
    "Warning: 0"

test_edit W06 "Report senza suggerimenti" \
    0 '/^suggestion\[\]=/d' \
    "Suggerimenti: 0"

test_edit W07 "Versione Lynis contenente soltanto spazi" \
    10 's/^lynis_version=.*/lynis_version=   /' \
    "Versione Lynis assente."

# Gruppo O: errori operativi.

run_test O01 "Errore operativo di lettura AWK" \
    2 "$TEST_DIR/report-inesistente.dat"

echo "============================================================"
printf 'TEST SUPERATI: %d\n' "$PASSED"
printf 'TEST FALLITI:  %d\n' "$FAILED"
printf 'TEST TOTALI:   %d\n' "$((PASSED + FAILED))"
echo "============================================================"

if (( FAILED > 0 )); then
    exit 1
fi

exit 0
