#!/usr/bin/python3
"""Suite dispatch moduli: usa esclusivamente funzioni di audit simulate."""
from pathlib import Path
import tempfile
import re
import subprocess
import sys
import os

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "usr/local/bin/sysguard-v2"
SOURCE = SCRIPT.read_text().rstrip() + "\n"
# Rimuovere il punto d'ingresso, senza mai eseguire il vero script.
assert SOURCE.endswith('main "$@"\n')
SOURCE = SOURCE[:-len('main "$@"\n')]
MOCK = r'''
require_root() { :; }
acquire_lock() { :; }
cleanup() { :; }
init_log() { :; }
python_helper() {
    [[ "$1" == sysguard-audit-plan.py && "$2" == --validate ]] || return 99
    shift 2
    /usr/bin/python3 -I -c 'import sys,runpy;m=runpy.run_path(sys.argv[1]);
try: m["parse_cli"](sys.argv[2:])
except m["UsageError"]: sys.exit(2)' "$CONFIG_RESOLVER" "$@"
}
load_audit_plan() {
    ALLOW_DEBIAN_TIME_COMPAT=0
    [[ "${2:-}" != --allow-debian-feed-time-anomaly ]] || ALLOW_DEBIAN_TIME_COMPAT=1
    return 0
}
log() { printf '%s\n' "$*"; }
log_only() { printf '%s\n' "$*"; }
platform_diagnostics() { echo "$BACKEND"; return "$BACKEND_RC"; }
aide_config_check() { echo CALL:config; if (( CONFIG_FAIL )); then result_error config; return 1; fi; result_ok config; }
aide_check() { echo CALL:aide; result_ok aide; }
aide_init() { echo CALL:init; result_ok init; }
aide_update() { echo CALL:update; result_ok update; }
aide_compare() { echo CALL:compare; result_ok compare; }
aide_promote() { echo CALL:promote; result_ok promote; }
rkhunter_check() { echo CALL:rkhunter; result_ok rkhunter; }
rkhunter_propupd() { echo CALL:propupd; result_ok propupd; }
debsecan_check() { echo CALL:debsecan; if (( SCAN_FAIL )); then result_error debsecan; else result_ok debsecan; DB_RAW=raw; DB_REPORT=report; DB_STATUS=0; fi; }
oval_check() { echo CALL:oval; if (( OVAL_FAIL )); then result_error oval; else result_ok oval; OVAL_DETAILS=details; OVAL_REPORT=report; OVAL_STATUS=0; fi; }
correlate_checks() { if [[ -n "$DB_STATUS" && -n "$OVAL_STATUS" ]]; then echo CALL:correlate; fi; }
lynis_check() { echo CALL:lynis; result_ok lynis; }
AIDE="$PWD/aide"
RKHUNTER="$PWD/rkhunter"
DEBSECAN="$PWD/debsecan"
LYNIS="$PWD/lynis"
OSCAP="$PWD/oscap"
main "$@"
'''
passed = failed = 0


def scenario(name, opt="--check", available=("aide", "rkhunter", "debsecan", "lynis"),
             backend="debsecan", backend_rc=0, config_fail=0, scan_fail=0, oval_fail=0, broken=None,
             rc=0, calls=(), skips=0, error_contains=None, extra=()):
    global passed, failed
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)
        for component in available:
            f = path/component
            # A symlink resolves to an executable on the system mount,
            # even if TMPDIR itself is mounted noexec.
            if component == broken:
                f.write_text("NOT EXECUTABLE CODE\n")
                f.chmod(0o600)
            else:
                f.symlink_to("/usr/bin/true")
        script = path/"mock.sh"
        script.write_text(SOURCE + MOCK)
        env = dict(os.environ, BACKEND=backend, BACKEND_RC=str(backend_rc),
                   CONFIG_RESOLVER=str(ROOT/"usr/local/lib/sysguard/sysguard-config.py"), CONFIG_FAIL=str(config_fail), SCAN_FAIL=str(scan_fail), OVAL_FAIL=str(oval_fail))
        p = subprocess.run(["/bin/bash", "--noprofile", "--norc", str(script), opt, *extra],
                           cwd=d, env=env, text=True, capture_output=True, timeout=15)
        actual = tuple(re.findall(r"^CALL:(\w+)$", p.stdout, flags=re.M))
        nskip = sum(line.startswith("[SKIP]") for line in p.stdout.splitlines())
        ok = (p.returncode == rc and actual == calls and nskip == skips and
              (error_contains is None or error_contains in p.stdout))
        print("[PASS]" if ok else "[FAIL]", name)
        if not ok:
            print("Atteso:", rc, calls, skips, "Ricevuto:", p.returncode, actual, nskip)
            print(p.stdout, p.stderr)
        passed += bool(ok)
        failed += not ok


print("=" * 60)
print("SYSGUARD - NON REGRESSIONE MODULI OPZIONALI")
print("=" * 60)
allcalls=("config","aide","rkhunter","debsecan","lynis")
scenario("Tutti disponibili", calls=allcalls)
scenario("AIDE assente", available=("rkhunter","debsecan","lynis"), rc=10, skips=1, calls=allcalls[2:])
scenario("rkhunter assente", available=("aide","debsecan","lynis"), rc=10, skips=1, calls=("config","aide","debsecan","lynis"))
scenario("debsecan assente", available=("aide","rkhunter","lynis"), rc=10, skips=1, calls=("config","aide","rkhunter","lynis"))
scenario("Lynis assente", available=("aide","rkhunter","debsecan"), rc=10, skips=1, calls=allcalls[:-1])
scenario("Tutti assenti: nessun falso OK", available=(), rc=1, skips=4, error_contains="Nessun controllo operativo")
scenario("Binario presente ma non eseguibile", broken="aide", rc=1, calls=allcalls[2:], error_contains="non eseguibile")
scenario("AIDE config fallita: nessuna scansione AIDE", config_fail=1, rc=1, calls=("config","rkhunter","debsecan","lynis"))
scenario("Errore scanner prevale su skip", available=("debsecan",), scan_fail=1, rc=1, skips=3, calls=("debsecan",))
scenario("Ubuntu: debsecan non invocato", backend="oval", rc=10, skips=1, calls=("config","aide","rkhunter","lynis"))
scenario("Derivata non verificata", backend="none", rc=10, skips=1, calls=("config","aide","rkhunter","lynis"))
scenario("Identificazione backend fallita", backend_rc=1, rc=1, calls=("config","aide","rkhunter","lynis"))
scenario("Backend inatteso", backend="oops", rc=1, calls=("config","aide","rkhunter","lynis"))
scenario("Offline esclude debsecan senza skip", opt="--offline", backend_rc=1, calls=("config","aide","rkhunter","lynis"))
scenario("Offline parziale", opt="--offline", available=("lynis",), rc=10, skips=2, calls=("lynis",))
scenario("Offline nessun modulo", opt="--offline", available=(), rc=1, skips=3)
for opt, mod, call in [("--init","aide","init"),("--update","aide","update"),("--compare","aide","compare"),("--promote","aide","promote"),("--rkhunter","rkhunter","rkhunter"),("--rkhunter-propupd","rkhunter","propupd"),("--debsecan","debsecan","debsecan"),("--lynis","lynis","lynis")]:
    scenario(opt+" disponibile", opt=opt, available=(mod,), calls=(call,))
    scenario(opt+" assente: ERROR", opt=opt, available=(), rc=1)
scenario("Richiesta debsecan su Ubuntu rifiutata", opt="--debsecan", backend="oval", rc=1)
scenario("Richiesta debsecan su derivata rifiutata", opt="--debsecan", backend="none", rc=1)
scenario("Selezione automatica Debian", opt="--vulnerabilities", calls=("debsecan",))
scenario("Selezione automatica Debian senza scanner", opt="--vulnerabilities", available=(), rc=1)
scenario("Selezione automatica Ubuntu senza OVAL", opt="--vulnerabilities", backend="oval", rc=1, error_contains="non installato")
scenario("Selezione automatica derivata senza backend", opt="--vulnerabilities", backend="none", rc=1)
scenario("Richiesta OVAL su Debian assente", opt="--oval", rc=1, error_contains="non installato")
scenario("Richiesta OVAL su Ubuntu assente", opt="--oval", backend="oval", rc=1, error_contains="non installato")
scenario("Richiesta OVAL su derivata bloccata", opt="--oval", backend="none", rc=1)
scenario("Selezione automatica con errore piattaforma", opt="--vulnerabilities", backend_rc=1, rc=1)
scenario("Backend imprevisto per comando generico", opt="--vulnerabilities", backend="invalid", rc=1)
scenario("Debian OVAL esplicito", opt="--oval", available=("oscap",), calls=("oval",))
scenario("Ubuntu OVAL esplicito", opt="--oval", backend="oval", available=("oscap",), calls=("oval",))
scenario("Debian fallback solo se assente", opt="--vulnerabilities", available=("oscap",), calls=("oval",))
scenario("Debian nessun fallback se errore", opt="--vulnerabilities", available=("oscap","debsecan"), scan_fail=1, rc=1, calls=("debsecan",))
scenario("Debian nessun fallback se non eseguibile", opt="--vulnerabilities", available=("oscap","debsecan"), broken="debsecan", rc=1)
scenario("Debian auto preferisce debsecan", opt="--vulnerabilities", available=("oscap","debsecan"), calls=("debsecan",))
scenario("Debian all", opt="--vulnerabilities-all", available=("oscap","debsecan"), calls=("debsecan","oval","correlate"))
scenario("Debian all errore debsecan", opt="--vulnerabilities-all", available=("oscap","debsecan"), scan_fail=1, rc=1, calls=("debsecan","oval"))
scenario("Debian all errore OVAL", opt="--vulnerabilities-all", available=("oscap","debsecan"), oval_fail=1, rc=1, calls=("debsecan","oval"))
scenario("Debian all senza OVAL", opt="--vulnerabilities-all", available=("debsecan",), rc=1, calls=("debsecan",))
scenario("Debian all senza debsecan", opt="--vulnerabilities-all", available=("oscap",), rc=1, calls=("oval",))
scenario("Ubuntu all solo OVAL", opt="--vulnerabilities-all", backend="oval", available=("oscap","debsecan"), calls=("oval",))
scenario("Derivata all rifiutato", opt="--vulnerabilities-all", backend="none", available=("oscap","debsecan"), rc=1)
scenario("Ubuntu full OVAL", backend="oval", available=("aide","rkhunter","oscap","lynis"), calls=("config","aide","rkhunter","oval","lynis"))
scenario("Offline nessun OVAL", opt="--offline", available=("aide","rkhunter","oscap","lynis"), calls=("config","aide","rkhunter","lynis"))
compat=("--allow-debian-feed-time-anomaly",)
scenario("Debian compat OVAL esplicito",opt="--oval",extra=compat,available=("oscap",),calls=("oval",))
scenario("Debian compat all esplicito",opt="--vulnerabilities-all",extra=compat,available=("oscap","debsecan"),calls=("debsecan","oval","correlate"))
scenario("Ubuntu compat rifiutata",opt="--oval",extra=compat,backend="oval",available=("oscap",),rc=1)
scenario("Ubuntu all compat rifiutata",opt="--vulnerabilities-all",extra=compat,backend="oval",available=("oscap","debsecan"),rc=1)
scenario("Derivata compat rifiutata",opt="--oval",extra=compat,backend="none",available=("oscap",),rc=1)
scenario("Offline compat rifiutata",opt="--offline",extra=compat,rc=2)
scenario("Check compat rifiutata",opt="--check",extra=compat,rc=2)
scenario("Flag duplicato rifiutato",opt="--oval",extra=compat*2,rc=2)
scenario("Flag sconosciuto rifiutato",opt="--oval",extra=("--extra",),rc=2)
print("=" * 60)
print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed + failed}")
print("=" * 60)
sys.exit(bool(failed))
