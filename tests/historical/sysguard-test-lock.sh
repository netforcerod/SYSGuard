#!/bin/bash
# Verifica offline flock reale, percorsi privati, proprietario root simulato.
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
    cat -- "$DEV" > "$DIR/source" || exit 2
fi
bash -n "$DIR/source" || exit 2
sed -n -e '/^acquire_lock() {/,/^}/p' \
       -e '/^release_lock() {/,/^}/p' \
       -e '/^cleanup() {/,/^}/p' \
       -e '/^timestamp() {/,/^}/p' "$DIR/source" > "$DIR/functions"
bash -n "$DIR/functions" || exit 2
source "$DIR/functions"
for name in acquire_lock release_lock cleanup timestamp; do
    declare -F "$name" >/dev/null || { echo "Funzione assente: $name"; exit 2; }
done
[[ -x /usr/bin/flock ]] || { echo "flock non disponibile"; exit 2; }

stat() {
    # Metadati reali di tipo, permessi, link; solo proprietari simulati.
    local path="${@: -1}" mode links
    if [[ "$1 $2" == "-c %u:%g:%a" && "$path" == "$LOCK_DIR" ]]; then
        mode="$(/usr/bin/stat -c '%a' -- "$path")" || return 1
        printf '%s:0:%s\n' "$DIR_OWNER" "$mode"
    elif [[ "$1 $2" == "-c %u:%g:%h:%a" && "$path" == "$LOCK_FILE" ]]; then
        mode="$(/usr/bin/stat -c '%a' -- "$path")" || return 1
        links="$(/usr/bin/stat -c '%h' -- "$path")" || return 1
        printf '%s:0:%s:%s\n' "$FILE_OWNER" "$links" "$mode"
    else
        /usr/bin/stat "$@"
    fi
}

eq() { [[ "$1" == "$2" ]] || { echo "ASSERT: atteso [$2], ricevuto [$1]"; exit 97; }; }
contains() { grep -Fq -- "$2" "$1" || { echo "ASSERT: testo assente $2"; exit 97; }; }
setup() {
    mkdir -m 700 -- "$LOCK_DIR"
    : > "$LOCK_FILE"
    chmod 600 "$LOCK_FILE"
}
probe() { /usr/bin/flock -n -E 75 "$LOCK_FILE" /bin/true; }
reject() {
    acquire_lock > diagnostic 2>&1
    eq "$?" 1
    eq "$LOCK_FD" ""
    contains diagnostic "$1"
}

test_case() {
    local id="$1" label="$2" code="$3" rc
    local case_dir="$DIR/$id"
    mkdir -- "$case_dir" || exit 2
    (
        cd -- "$case_dir" || exit 99
        LOCK_DIR="$PWD/lockdir"
        LOCK_FILE="$LOCK_DIR/sysguard.lock"
        LOCK_FD="" FLOCK=/usr/bin/flock DIR_OWNER=0 FILE_OWNER=0
        LOG_FILE="$PWD/test.log"
        TMP_FILES=()
        : > "$LOG_FILE"
        # Il codice valutato appartiene ai casi statici definiti qui, non a input utente.
        eval "$code"
        exit 0
    ) > "$case_dir/result.log" 2>&1
    rc=$?
    if (( rc == 0 )); then
        printf '[PASS] %s  %s\n' "$id" "$label"
        ((PASSED+=1))
    else
        printf '[FAIL] %s  %s (codice %s)\n' "$id" "$label" "$rc"
        cat "$case_dir/result.log"
        if [[ -f "$case_dir/diagnostic" ]]; then cat "$case_dir/diagnostic"; fi
        ((FAILED+=1))
    fi
}

echo "============================================================"
echo "SYSGUARD - NON REGRESSIONE LOCK ESCLUSIVO"
echo "============================================================"

test_case A01 "Creazione lock e permessi" '
    acquire_lock; eq "$?" 0
    eq "$(/usr/bin/stat -c %a "$LOCK_DIR")" 700
    eq "$(/usr/bin/stat -c %a "$LOCK_FILE")" 600
    release_lock; eq "$?" 0; eq "$LOCK_FD" ""'
test_case A02 "File lock persistente, stesso inode" '
    setup; before="$(/usr/bin/stat -c %i "$LOCK_FILE")"
    acquire_lock; eq "$?" 0; release_lock; eq "$?" 0
    eq "$(/usr/bin/stat -c %i "$LOCK_FILE")" "$before"'
test_case A03 "Secondo processo escluso da flock reale" '
    acquire_lock; eq "$?" 0
    probe; eq "$?" 75
    ( LOCK_FD=""; reject "già in esecuzione" ); eq "$?" 0
    probe; eq "$?" 75
    release_lock; eq "$?" 0'
test_case A04 "Riacquisizione dopo rilascio" '
    acquire_lock; eq "$?" 0; release_lock; eq "$?" 0
    acquire_lock; eq "$?" 0; release_lock; eq "$?" 0
    probe; eq "$?" 0'
test_case A05 "Cleanup conserva WARNING e rilascia lock" '
    ( acquire_lock; eq "$?" 0; trap cleanup EXIT; exit 10 )
    eq "$?" 10; probe; eq "$?" 0'
test_case A06 "Cleanup fallimento rilascio diventa ERROR" '
    ( acquire_lock; eq "$?" 0; FLOCK=/bin/false; trap cleanup EXIT; exit 10 ) > diagnostic 2>&1
    eq "$?" 1; contains diagnostic "rilascio lock SYSGuard fallito"
    probe; eq "$?" 0'

test_case B01 "Directory symlink" '
    mkdir target; ln -s "$PWD/target" "$LOCK_DIR"
    reject "directory lock SYSGuard non protetta"'
test_case B02 "Directory sostituita da file" '
    : > "$LOCK_DIR"; reject "directory lock SYSGuard non protetta"'
test_case B03 "Directory permessi non sicuri" '
    setup; chmod 755 "$LOCK_DIR"; reject "directory lock SYSGuard non protetta"'
test_case B04 "Directory proprietario non autorizzato" '
    setup; DIR_OWNER=1001; reject "directory lock SYSGuard non protetta"'
test_case B05 "File lock symlink" '
    setup; rm "$LOCK_FILE"; echo SAFE > target; ln -s "$PWD/target" "$LOCK_FILE"
    reject "file lock SYSGuard non protetto"; eq "$(cat target)" SAFE'
test_case B06 "File lock hard link multipli" '
    setup; ln "$LOCK_FILE" linked; reject "file lock SYSGuard non protetto"'
test_case B07 "File lock FIFO" '
    setup; rm "$LOCK_FILE"; mkfifo "$LOCK_FILE"; reject "file lock SYSGuard non protetto"'
test_case B08 "File lock directory" '
    setup; rm "$LOCK_FILE"; mkdir "$LOCK_FILE"; reject "file lock SYSGuard non protetto"'
test_case B09 "File lock proprietario non autorizzato" '
    setup; FILE_OWNER=1001; reject "file lock SYSGuard non protetto"'
test_case B10 "File lock permessi non sicuri" '
    setup; chmod 644 "$LOCK_FILE"; reject "file lock SYSGuard non protetto"'
test_case B11 "flock non disponibile" '
    FLOCK="$PWD/absent"; reject "flock non disponibile"'
test_case B12 "Errore operativo flock" '
    FLOCK=/bin/false; reject "acquisizione lock SYSGuard fallita"
    probe; eq "$?" 0'
test_case B13 "File lock symlink pendente" '
    setup; rm "$LOCK_FILE"; ln -s "$PWD/absent" "$LOCK_FILE"
    reject "file lock SYSGuard non protetto"; [[ ! -e absent ]] || exit 97'
test_case B14 "Directory lock symlink pendente" '
    ln -s "$PWD/absent" "$LOCK_DIR"
    reject "directory lock SYSGuard non protetta"; [[ ! -e absent ]] || exit 97'

echo "============================================================"
printf 'TEST SUPERATI: %d\nTEST FALLITI:  %d\nTEST TOTALI:   %d\n' "$PASSED" "$FAILED" "$((PASSED+FAILED))"
echo "============================================================"
if (( FAILED > 0 )); then exit 1; fi
exit 0
