#!/usr/bin/python3
"""SYSGuard DEV: collaudi offline AIDE, logging, temporanei, log, Lynis.
Uso: /usr/bin/python3 sysguard-test-dev-completo.py [SYSGuard_DEV]
Sudo solo per leggere DEV se necessario; ogni funzione gira in un Bash isolato.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

DEFAULT = "/usr/local/bin/sysguard-v2"
FUNCTIONS = """
timestamp logging_fatal log_only log title_console banner_line section_heading log_append log_display run_logged
info ok warn error result_ok result_warning result_error new_temp cleanup
init_log check_program confirm aide_config_check aide_check aide_init
aide_update aide_compare_raw aide_compare aide_promote lynis_check
""".split()

PRELUDE = r'''
set -uo pipefail
umask 077
export LC_ALL=C
export TMPDIR="$PWD"
VERSION=2.1
LOG_DIRECTORY="$PWD"
LOG_FILE="$PWD/test.log"
AIDE=mock_aide
AIDE_CONF="$PWD/aide.conf"
AIDE_DB="$PWD/baseline.db"
AIDE_DB_OUT="$PWD/candidate.db"
LYNIS=mock_lynis
AWK=mock_awk
LYNIS_VALIDATOR="$PWD/validator.awk"
LYNIS_REPORT="$PWD/report.dat"
ERRORS=0 WARNINGS=0 CONTROLS_OK=0
TMP_FILES=() REPLY=""
CHECK_RC=0 CONFIG_RC=0 COMPARE_RC=0 INIT_RC=0 UPDATE_RC=0
PRODUCE=1 FAIL_TEMP=0 FAIL_SED=0 FAIL_CP=0 FAIL_MV=0 FAIL_CHOWN=0
FAIL_CHMOD=0 MISSING_PROGRAM="" FAIL_RM="" LOG_OWNER=0
DB_OWNER=0 DB_GROUP=0 DIR_OWNER=0 DIR_MODE=700
LYNIS_RC=0 LYNIS_MODE=create VALIDATOR_RC=0 WARNING_COUNT=0
FAIL_STAT=0
python_helper() {
    [[ "$1" == sysguard-lynis-log-normalize.py ]] || return 2
    shift
    /usr/bin/python3 -I "$NORMALIZER" "$@"
}
: > "$LOG_FILE"; : > trace; : > stat-trace
printf 'BASELINE\n' > "$AIDE_DB"
printf 'CANDIDATE\n' > "$AIDE_DB_OUT"
printf 'database_in=file:old\ndatabase_out=file:out\ndatabase_new=file:new\n' > "$AIDE_CONF"
: > "$LYNIS_VALIDATOR"

fail() { printf 'ASSERT: %s\n' "$*" >&2; exit 97; }
eq() { [[ "$1" == "$2" ]] || fail "atteso [$2], ricevuto [$1]"; }
counts() { eq "$CONTROLS_OK:$WARNINGS:$ERRORS" "$1"; }
contains() { /usr/bin/grep -Fq -- "$2" "$1" || fail "testo mancante [$2] in $1"; }
absent() { if /usr/bin/grep -Fq -- "$2" "$1"; then fail "testo inatteso [$2] in $1"; fi; }
exists() { [[ -f "$1" ]] || fail "file assente: $1"; }
missing() { [[ ! -e "$1" && ! -L "$1" ]] || fail "file inatteso: $1"; }
original() { eq "$(cat "$AIDE_DB")" BASELINE; }
candidate() { eq "$(cat "$AIDE_DB_OUT")" CANDIDATE; }
promoted() { eq "$(cat "$AIDE_DB")" CANDIDATE; missing "$AIDE_DB_OUT"; }
calls() { eq "$(cat trace)" "$1"; }

check_program() {
    if [[ "$1" == "$MISSING_PROGRAM" ]]; then
        result_error "$2 non disponibile (simulazione)."
        return 1
    fi
    if declare -F "$1" >/dev/null; then return 0; fi
    fail "programma non simulato: $1"
}
mock_aide() {
    local mode="${2:-}" conf="${1#--config=}"
    [[ "$1" == --config=* && "$conf" == "$PWD/"* ]] || fail "config non isolata"
    printf '%s\n' "$mode" >> trace
    echo "OUTPUT AIDE SIMULATO"
    echo "STDERR AIDE SIMULATO" >&2
    case "$mode" in
        --config-check) return "$CONFIG_RC";;
        --check) return "$CHECK_RC";;
        --init|--update)
            if (( PRODUCE )); then printf 'CANDIDATE\n' > "$AIDE_DB_OUT"; fi
            if [[ "$mode" == --init ]]; then return "$INIT_RC"; else return "$UPDATE_RC"; fi;;
        --compare)
            /usr/bin/grep -Fxq -- "database_in=file:$AIDE_DB" "$conf" || return 66
            /usr/bin/grep -Fxq -- "database_new=file:$AIDE_DB_OUT" "$conf" || return 66
            return "$COMPARE_RC";;
        *) return 99;;
    esac
}
mock_lynis() {
    echo lynis >> trace
    echo "OUTPUT LYNIS SIMULATO"
    echo "STDERR LYNIS SIMULATO" >&2
    case "$LYNIS_MODE" in
        create) printf 'REPORT AGGIORNATO E SIMULATO\n' > "$LYNIS_REPORT";;
        keep|missing) ;;
        *) fail "modo Lynis sconosciuto";;
    esac
    return "$LYNIS_RC"
}
mock_awk() {
    if [[ "${1:-}" == -f ]]; then
        echo validator >> trace
        if (( VALIDATOR_RC != 0 )); then
            echo "Validatore simulato: errore"
            return "$VALIDATOR_RC"
        fi
        printf '[OK] Struttura report valida.\nWarning: %s\n' "$WARNING_COUNT"
        return 0
    fi
    echo parser >> trace
    /usr/bin/awk "$@"
}
mktemp() {
    if (( FAIL_TEMP )); then echo "mktemp simulato fallito" >&2; return 1; fi
    /usr/bin/mktemp "$@"
}
sed() {
    if (( FAIL_SED )); then echo "sed simulato fallito" >&2; return 2; fi
    /usr/bin/sed "$@"
}
cp() {
    if (( FAIL_CP )); then echo "cp simulato fallito" >&2; return 1; fi
    [[ "${@: -2:1}" == "$PWD/"* && "${@: -1}" == "$PWD/"* ]] || return 99
    /usr/bin/cp "$@"
}
mv() {
    if (( FAIL_MV )); then echo "mv simulato fallito" >&2; return 1; fi
    [[ "${@: -2:1}" == "$PWD/"* && "${@: -1}" == "$PWD/"* ]] || return 99
    /usr/bin/mv "$@"
}
chown() {
    [[ "$*" == "root:root $AIDE_DB_OUT" ]] || return 99
    if (( FAIL_CHOWN )); then echo "chown simulato fallito" >&2; return 1; fi
    return 0
}
chmod() {
    if (( FAIL_CHMOD )); then echo "chmod simulato fallito" >&2; return 1; fi
    [[ "${@: -1}" == "$PWD/"* ]] || return 99
    /usr/bin/chmod "$@"
}
rm() {
    if [[ -n "$FAIL_RM" && "${@: -1}" == "$FAIL_RM" ]]; then
        echo "rm simulato fallito" >&2; return 1
    fi
    /usr/bin/rm "$@"
}
stat() {
    if [[ "$1 $2" == "-c %u:%g:%a" && "${@: -1}" == "$PWD" ]]; then
        printf '%s:0:%s\n' "$DIR_OWNER" "$DIR_MODE"
        return 0
    fi
    if [[ ("$1 $2" == "-c %u:%g:%h" || "$1 $2" == "-c %u:%g:%h:%a") &&
          ("${@: -1}" == "$AIDE_DB" || "${@: -1}" == "$AIDE_DB_OUT") ]]; then
        local links mode
        links="$(/usr/bin/stat -c '%h' -- "${@: -1}")" || return 1
        if [[ "$2" == "%u:%g:%h:%a" ]]; then
            mode="$(/usr/bin/stat -c '%a' -- "${@: -1}")" || return 1
            printf '%s:%s:%s:%s\n' "$DB_OWNER" "$DB_GROUP" "$links" "$mode"
        else
            printf '%s:%s:%s\n' "$DB_OWNER" "$DB_GROUP" "$links"
        fi
        return 0
    fi
    if [[ "$1 $2" == "-c %u:%g:%h" && "${@: -1}" == "$LOG_FILE" ]]; then
        local links
        links="$(/usr/bin/stat -c '%h' -- "$LOG_FILE")" || return 1
        printf '%s:0:%s\n' "$LOG_OWNER" "$links"
        return 0
    fi
    if [[ "${@: -1}" == "$LYNIS_REPORT" ]]; then
        echo stat >> stat-trace
        if (( FAIL_STAT == $(wc -l < stat-trace) )); then
            echo "stat simulato fallito" >&2; return 1
        fi
    fi
    /usr/bin/stat "$@"
}
mock_command() { echo "STDOUT SIMULATO"; echo "STDERR SIMULATO" >&2; return "$1"; }
'''

def collect():
    cases=[]
    def add(group, label, code):
        number=sum(x[0].startswith(group) for x in cases)+1
        cases.append((f"{group}{number:02}",label,code))
    # AIDE: configurazione.
    add("A","Configurazione valida",'aide_config_check; eq "$?" 0; counts 1:0:0; calls --config-check; contains "$LOG_FILE" "STDERR AIDE SIMULATO"')
    add("A","Configurazione non valida",'CONFIG_RC=14; aide_config_check; eq "$?" 1; counts 0:0:1')
    add("A","Configurazione assente",'rm "$AIDE_CONF"; aide_config_check; eq "$?" 1; counts 0:0:1; calls ""')
    add("A","Programma assente",'MISSING_PROGRAM=mock_aide; aide_config_check; eq "$?" 1; counts 0:0:1; calls ""')
    add("A","Errore file temporaneo",'FAIL_TEMP=1; aide_config_check; eq "$?" 1; counts 0:0:1; calls ""')
    # AIDE: check.
    for rc in [0,1,2,3,4,5,6,7,14]:
        c="1:0:0" if rc==0 else "0:1:0" if rc<=7 else "0:0:1"
        add("B",f"Check codice {rc}",f'CHECK_RC={rc}; aide_check; counts {c}; calls --check; original; candidate; contains "$LOG_FILE" "STDERR AIDE SIMULATO"')
    add("B","Baseline assente",'rm "$AIDE_DB"; aide_check; counts 0:0:1; calls ""')
    # AIDE: init/update.
    for mode in ["init","update"]:
        prep='rm "$AIDE_DB_OUT"' + ('; rm "$AIDE_DB"' if mode=="init" else "")
        suffix='; missing "$AIDE_DB"' if mode=="init" else '; original'
        add("C",f"{mode}: candidato generato",f'{prep}; aide_{mode}; counts 2:0:0; candidate{suffix}')
        add("C",f"{mode}: candidato mancante",f'{prep}; PRODUCE=0; aide_{mode}; counts 1:0:1; missing "$AIDE_DB_OUT"{suffix}')
        add("C",f"{mode}: errore operativo",f'{prep}; {mode.upper()}_RC=14; aide_{mode}; counts 1:0:1{suffix}')
        add("C",f"{mode}: configurazione non valida",f'{prep}; CONFIG_RC=14; aide_{mode}; counts 0:0:1; calls --config-check; missing "$AIDE_DB_OUT"{suffix}')
        add("C",f"{mode}: candidato esistente",('rm "$AIDE_DB"; ' if mode=="init" else '')+f'aide_{mode}; counts 0:0:1; calls ""; candidate')
    add("C","Init con baseline esistente",'aide_init; counts 0:0:1; calls ""; original')
    add("C","Update senza baseline",'rm "$AIDE_DB"; aide_update; counts 0:0:1; calls ""; candidate')
    for rc in range(1, 8):
        add("C", f"Update codice {rc}: candidato con differenze",
            f'rm "$AIDE_DB_OUT"; UPDATE_RC={rc}; aide_update; counts 1:1:0; candidate; original; contains "$LOG_FILE" "Database candidato generato con differenze"')
        add("C", f"Update codice {rc}: candidato mancante",
            f'rm "$AIDE_DB_OUT"; PRODUCE=0; UPDATE_RC={rc}; aide_update; counts 1:0:1; missing "$AIDE_DB_OUT"; original')
    # AIDE: compare. Errori di preparazione devono essere ERROR, non WARNING.
    for rc in [0,1,2,3,4,5,6,7,14]:
        c="1:0:0" if rc==0 else "0:1:0" if rc<=7 else "0:0:1"
        add("D",f"Confronto codice {rc}",f'COMPARE_RC={rc}; aide_compare; counts {c}; calls $\'--config-check\n--compare\'; original; candidate')
    add("D","Confronto senza candidato: ERROR",'rm "$AIDE_DB_OUT"; aide_compare; counts 0:0:1; calls ""')
    add("D","Confronto sed fallito: ERROR",'FAIL_SED=1; aide_compare; counts 0:0:1; calls ""; contains "$LOG_FILE" "sed simulato fallito"')
    add("D","Confronto config fallita: ERROR",'CONFIG_RC=14; aide_compare; counts 0:0:1; calls --config-check')
    add("D","Confronto temp fallito: ERROR",'FAIL_TEMP=1; aide_compare; counts 0:0:1; calls ""')
    # AIDE: promote, tutti i file sotto directory temporanea.
    add("E","Promozione normale con backup",'aide_promote <<< s; counts 1:0:0; promoted; shopt -s nullglob; backups=("$AIDE_DB".bak-*); eq "${#backups[@]}" 1; eq "$(cat "${backups[0]}")" BASELINE; eq "$(/usr/bin/stat -c %a "$AIDE_DB")" 600')
    add("E","Promozione differenze confermate",'COMPARE_RC=3; aide_promote <<< $\'s\ns\'; counts 1:0:0; promoted')
    add("E","Promozione rifiuto differenze",'COMPARE_RC=3; aide_promote <<< n; counts 0:0:0; original; candidate')
    add("E","Promozione rifiuto finale",'aide_promote <<< n; counts 0:0:0; original; candidate')
    add("E","Prima promozione confermata",'rm "$AIDE_DB"; aide_promote <<< s; counts 1:0:0; promoted')
    add("E","Candidato assente",'rm "$AIDE_DB_OUT"; aide_promote <<< s; counts 0:0:1; original; calls ""')
    add("E","Confronto operativo fallito",'COMPARE_RC=14; aide_promote <<< $\'s\ns\'; counts 0:0:1; original; candidate; absent "$LOG_FILE" "[PROMPT]"')
    add("E","Backup fallito",'FAIL_CP=1; aide_promote <<< s; counts 0:0:1; original; candidate')
    add("E","Spostamento fallito",'FAIL_MV=1; aide_promote <<< s; counts 0:0:1; original; candidate')
    add("E","Chown fallito: baseline preservata",'FAIL_CHOWN=1; aide_promote <<< s; counts 0:0:1; original; candidate; absent "$LOG_FILE" "Nuova baseline AIDE promossa"')
    add("E","Chmod fallito: baseline preservata",'FAIL_CHMOD=1; aide_promote <<< s; counts 0:0:1; original; candidate; absent "$LOG_FILE" "Nuova baseline AIDE promossa"')
    for fault in ["FAIL_SED=1","CONFIG_RC=14"]:
        add("E",f"Blocco promozione con {fault}",fault+'; aide_promote <<< $\'s\ns\'; original; candidate; counts 0:0:1; absent "$LOG_FILE" "[PROMPT]"')
    add("E","Candidato symlink rifiutato",'rm "$AIDE_DB_OUT"; echo SAFE > target; ln -s "$PWD/target" "$AIDE_DB_OUT"; aide_promote <<< s; counts 0:0:1; original; eq "$(cat target)" SAFE; calls ""')
    add("E","Candidato symlink pendente rifiutato",'rm "$AIDE_DB_OUT"; ln -s "$PWD/absent" "$AIDE_DB_OUT"; aide_promote <<< s; counts 0:0:1; original; missing absent; calls ""')
    add("E","Candidato directory rifiutato",'rm "$AIDE_DB_OUT"; mkdir "$AIDE_DB_OUT"; aide_promote <<< s; counts 0:0:1; original; calls ""')
    add("E","Candidato FIFO rifiutato",'rm "$AIDE_DB_OUT"; mkfifo "$AIDE_DB_OUT"; aide_promote <<< s; counts 0:0:1; original; calls ""')
    add("E","Candidato con hard link rifiutato",'ln "$AIDE_DB_OUT" linked; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Baseline symlink rifiutata",'rm "$AIDE_DB"; echo SAFE > target; ln -s "$PWD/target" "$AIDE_DB"; aide_promote <<< s; counts 0:0:1; candidate; eq "$(cat target)" SAFE; calls ""')
    add("E","Baseline symlink pendente rifiutata",'rm "$AIDE_DB"; ln -s "$PWD/absent" "$AIDE_DB"; aide_promote <<< s; counts 0:0:1; candidate; missing absent; calls ""')
    add("E","Baseline directory rifiutata",'rm "$AIDE_DB"; mkdir "$AIDE_DB"; aide_promote <<< s; counts 0:0:1; candidate; calls ""')
    add("E","Baseline hard link rifiutato",'ln "$AIDE_DB" linked; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Proprietario database non autorizzato",'DB_OWNER=1001; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Gruppo database non autorizzato",'DB_GROUP=1001; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Directory database proprietario non autorizzato",'DIR_OWNER=1001; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Directory database permessi non sicuri",'DIR_MODE=755; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Percorsi database in directory distinte",'mkdir other; mv "$AIDE_DB_OUT" "$PWD/other/candidate.db"; AIDE_DB_OUT="$PWD/other/candidate.db"; aide_promote <<< s; counts 0:0:1; original; candidate; calls ""')
    add("E","Candidato finale non protetto: blocco promozione",'chmod 644 "$AIDE_DB_OUT"; chmod() { return 0; }; aide_promote <<< s; counts 0:0:1; original; candidate; absent "$LOG_FILE" "Nuova baseline AIDE promossa"')
    # Logging.
    add("F","log_only senza terminale",'log_only TEST > terminal; [[ ! -s terminal ]] || fail "output esposto"; contains "$LOG_FILE" TEST')
    add("F","log su terminale e file",'log TEST > terminal; eq "$(cat terminal)" TEST; contains "$LOG_FILE" TEST')
    add("F","log_append solo su file",'printf "RAW\n" > raw; log_append raw > terminal; eq "$(cat "$LOG_FILE")" RAW; [[ ! -s terminal ]] || fail "output esposto"')
    add("F","log_display duplica output",'printf "RAW\n" > raw; log_display raw > terminal; cmp raw terminal || fail "terminale"; cmp raw "$LOG_FILE" || fail "log"')
    for rc in [0,1,2,3,4,5,6,7,14]:
        add("F",f"run_logged conserva codice {rc}",f'run_logged output mock_command {rc} > terminal; eq "$?" {rc}; cmp terminal output || fail "output temporaneo"; cmp terminal "$LOG_FILE" || fail "log"; contains output "STDOUT SIMULATO"; contains output "STDERR SIMULATO"')
    add("F","Errore log_only fatale",'mkdir badlog; ( LOG_FILE="$PWD/badlog"; log_only TEST; exit 99 ) > terminal 2>&1; eq "$?" 1; contains terminal "Errore critico di logging"')
    add("F","Errore log_append fatale",'( log_append nonexistent; exit 99 ) > terminal 2>&1; eq "$?" 1; contains terminal "Errore critico di logging"')
    add("F","Errore log_display fatale",'( log_display nonexistent; exit 99 ) > terminal 2>&1; eq "$?" 1; contains terminal "Errore critico di logging"')
    add("F","Errore pipeline logging prioritario",'mkdir badlog; ( LOG_FILE="$PWD/badlog"; run_logged output mock_command 7; exit 99 ) > terminal 2>&1; eq "$?" 1; contains terminal "Pipeline di registrazione fallita"')
    add("F","Errore preparazione output fatale",'mkdir badout; ( run_logged badout mock_command 0; exit 99 ) > terminal 2>&1; eq "$?" 1; contains terminal "Preparazione file temporaneo fallita"')
    # Temp e cleanup.
    add("G","Creazione e registrazione di due temporanei",'new_temp || fail temp; f="$REPLY"; exists "$f"; new_temp || fail temp; g="$REPLY"; exists "$g"; [[ "$f" != "$g" ]] || fail "duplicati"; eq "${#TMP_FILES[@]}" 2')
    add("G","mktemp fallito senza REPLY residuo",'new_temp || fail temp; FAIL_TEMP=1; new_temp; eq "$?" 1; eq "$REPLY" ""; eq "${#TMP_FILES[@]}" 1; contains "$LOG_FILE" "mktemp simulato fallito"')
    for rc in [0,7]:
        add("G",f"Cleanup conserva codice {rc}",f'new_temp; f="$REPLY"; new_temp; g="$REPLY"; ( trap cleanup EXIT; exit {rc} ); eq "$?" {rc}; missing "$f"; missing "$g"')
        add("G",f"Cleanup errore rm con codice iniziale {rc}",f'new_temp; f="$REPLY"; new_temp; g="$REPLY"; FAIL_RM="$f"; ( trap cleanup EXIT; exit {rc} ) > terminal 2>&1; eq "$?" {rc or 1}; exists "$f"; missing "$g"; contains "$LOG_FILE" "Pulizia file temporaneo fallita"; contains terminal "Pulizia file temporaneo fallita"')
        add("G",f"Cleanup doppio errore con codice {rc}",f'new_temp; f="$REPLY"; new_temp; g="$REPLY"; FAIL_RM="$f"; mkdir badlog; ( LOG_FILE="$PWD/badlog"; trap cleanup EXIT; exit {rc} ) > terminal 2>&1; eq "$?" {rc or 1}; exists "$f"; missing "$g"; contains terminal "Impossibile registrare errore di pulizia"')
    # Protezione log; proprietario simulato, tipo/link reali.
    add("H","Creazione log 600",'rm "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 0; exists "$LOG_FILE"; eq "$(/usr/bin/stat -c %a "$LOG_FILE")" 600; contains "$LOG_FILE" "SYSGuard v2.1 - AVVIO"')
    add("H","File regolare esistente preservato",'echo precedente > "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 0; contains "$LOG_FILE" precedente')
    add("H","Symlink rifiutato",'echo originale > target; rm "$LOG_FILE"; ln -s "$PWD/target" "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 1; eq "$(cat target)" originale')
    add("H","Symlink pendente rifiutato",'rm "$LOG_FILE"; ln -s "$PWD/target" "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 1; missing target')
    add("H","Directory rifiutata",'rm "$LOG_FILE"; mkdir "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 1')
    add("H","FIFO rifiutata",'rm "$LOG_FILE"; mkfifo "$LOG_FILE"; ( init_log ) > terminal 2>&1; eq "$?" 1')
    add("H","Hard link multipli rifiutati",'ln "$LOG_FILE" hardlink; ( init_log ) > terminal 2>&1; eq "$?" 1; [[ ! -s hardlink ]] || fail "hardlink modificato"')
    add("H","Proprietario non autorizzato",'LOG_OWNER=1001; ( init_log ) > terminal 2>&1; eq "$?" 1')
    add("H","Chmod fallito",'FAIL_CHMOD=1; ( init_log ) > terminal 2>&1; eq "$?" 1; contains terminal "impossibile proteggere il file di log"')
    add("H","Directory log assente",'LOG_DIRECTORY="$PWD/absent-directory"; ( init_log ) > terminal 2>&1; eq "$?" 1; contains terminal "directory /var/log non disponibile"')
    # Lynis: ciclo vita, stat, exit code e validator; parser AWK autentico,
    # output validator simulato (la suite separata testa il vero validator).
    add("I","Report nuovo valido",'lynis_check; counts 1:0:0; contains "$LOG_FILE" "Report creato"; calls $\'lynis\nvalidator\nparser\'')
    add("I","Report aggiornato",'echo old > "$LYNIS_REPORT"; lynis_check; counts 1:0:0; contains "$LOG_FILE" "Report aggiornato"')
    add("I","Report invariato",'echo old > "$LYNIS_REPORT"; LYNIS_MODE=keep; lynis_check; counts 0:1:0; calls lynis; contains "$LOG_FILE" "invariati"')
    add("I","Report mancante",'LYNIS_MODE=missing; lynis_check; counts 0:1:0; calls lynis')
    add("I","Errore Lynis codice 5",'LYNIS_RC=5; lynis_check; counts 0:0:1; calls lynis; [[ ! -s stat-trace ]] || fail stat')
    add("I","Errore stat iniziale",'echo old > "$LYNIS_REPORT"; FAIL_STAT=1; lynis_check; counts 0:1:0; calls lynis; contains "$LOG_FILE" "stat iniziale"')
    add("I","Errore stat finale",'FAIL_STAT=1; lynis_check; counts 0:1:0; calls lynis; contains "$LOG_FILE" "stat finale"')
    add("I","Codice 78 con warning zero",'LYNIS_RC=78; lynis_check; counts 0:1:0; contains "$LOG_FILE" "codice 78"')
    add("I","Codice 78 con warning presenti",'LYNIS_RC=78; WARNING_COUNT=2; lynis_check; counts 0:1:0; contains "$LOG_FILE" "codice 78"')
    add("I","Validatore report non valido",'VALIDATOR_RC=10; lynis_check; counts 0:1:0; calls $\'lynis\nvalidator\'')
    add("I","Validatore errore operativo",'VALIDATOR_RC=2; lynis_check; counts 0:0:1; calls $\'lynis\nvalidator\'')
    add("I","Validatore assente",'rm "$LYNIS_VALIDATOR"; lynis_check; counts 0:0:1; calls ""')
    add("I","Lynis non disponibile",'MISSING_PROGRAM=mock_lynis; lynis_check; counts 0:0:1; calls ""')
    add("I","AWK non disponibile",'MISSING_PROGRAM=mock_awk; lynis_check; counts 0:0:1; calls ""')
    add("I","Errore temp Lynis",'FAIL_TEMP=1; lynis_check; counts 0:0:1; calls ""')
    return cases

def main():
    if len(sys.argv)>2:
        print(f"Uso: {sys.argv[0]} [SYSGuard_DEV]",file=sys.stderr)
        return 2
    path=Path(sys.argv[1] if len(sys.argv)==2 else DEFAULT)
    try:
        try: source=path.read_text(encoding="utf-8")
        except PermissionError:
            source=subprocess.check_output(["sudo","cat","--",str(path)],text=True)
        subprocess.run(["bash","-n"],input=source,text=True,check=True)
        funcs=[]
        for name in FUNCTIONS:
            match=re.search(r"^"+re.escape(name)+r"\(\) \{\n.*?^\}",source,re.M|re.S)
            if not match: raise ValueError(f"Funzione assente: {name}")
            # check_program e simulazioni vengono sostituiti dopo il caricamento.
            function=match.group()
            if name=="init_log":
                # Solo il controllo della directory viene parametrizzato per isolare il test.
                function=function.replace("[[ ! -d /var/log ]]", '[[ ! -d "$LOG_DIRECTORY" ]]')
            funcs.append(function)
        functions="\n\n".join(funcs)
    except (OSError,ValueError,subprocess.CalledProcessError) as error:
        print(f"ERRORE preparazione: {error}",file=sys.stderr); return 2
    # Usare TMPDIR ereditato, nessuna scrittura nei percorsi di sistema.
    root=Path(tempfile.mkdtemp(prefix="sysguard-dev-tests-"))
    good=bad=0
    print("="*60+"\nSYSGUARD - NON REGRESSIONE DEV COMPLETO\n"+"="*60,flush=True)
    for ident,label,code in collect():
        directory=root/ident; directory.mkdir(mode=0o700)
        # Bash legge lo script da stdin: compatibile con /tmp noexec.
        script=functions+"\n"+PRELUDE+"\n"+code+"\nexit 0\n"
        env=dict(os.environ,TMPDIR=str(directory),NORMALIZER=str(path.resolve().parent.parent/"lib/sysguard/sysguard-lynis-log-normalize.py"))
        try:
            result=subprocess.run(["/bin/bash","--noprofile","--norc"],input=script,
                cwd=directory,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20)
            output=result.stdout; rc=result.returncode
        except subprocess.TimeoutExpired as e:
            output=str(e); rc=124
        (directory/"result.log").write_text(output,encoding="utf-8")
        if rc==0:
            good+=1; print(f"[PASS] {ident}  {label}",flush=True)
        else:
            bad+=1; print(f"[FAIL] {ident}  {label} (codice {rc})\n{output}",flush=True)
            log=directory/"test.log"
            if log.is_file() and not log.is_symlink(): print(log.read_text(errors="replace"),flush=True)
    print("="*60+f"\nTEST SUPERATI: {good}\nTEST FALLITI:  {bad}\nTEST TOTALI:   {good+bad}\n"+"="*60)
    if bad: print(f"Diagnostica conservata in: {root}")
    else: shutil.rmtree(root)
    return int(bool(bad))

if __name__=="__main__":
    sys.exit(main())
