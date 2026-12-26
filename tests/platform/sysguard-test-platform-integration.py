#!/usr/bin/python3
"""Test di integrazione CLI; ogni percorso di audit viene bloccato nei fixture."""
from pathlib import Path
import tempfile
import subprocess
import re
import sys
import shutil

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "usr/local/bin/sysguard-v2"
COMPLETION = ROOT / "usr/local/share/bash-completion/completions/sysguard-v2"
passed = failed = 0


def check(name, cond):
    global passed, failed
    print("[PASS]" if cond else "[FAIL]", name)
    passed += bool(cond)
    failed += not cond


def bash(script, *args):
    return subprocess.run(["/bin/bash", "--noprofile", "--norc", str(script), *args],
                          capture_output=True, text=True, timeout=20)


print("=" * 60)
print("SYSGUARD - INTEGRAZIONE DIAGNOSTICA CLI")
print("=" * 60)
check("Sintassi SYSGuard", bash("-n", str(SCRIPT)).returncode == 0)
check("Sintassi completion", bash("-n", str(COMPLETION)).returncode == 0)
source = SCRIPT.read_text()
# Qualunque ingresso nel flusso di audit deve terminare PRIMA di toccare
# il filesystem di produzione, anche se la suite fosse eseguita da root.
for function in ("require_root", "acquire_lock", "init_log"):
    source, n = re.subn(r"^" + function + r"\(\) \{\n",
                        function + "() {\n    exit 77\n", source, flags=re.M)
    if n != 1:
        sys.exit("Fixture non sicuro: funzione mancante o duplicata: " + function)
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    script = root / "bin/sysguard-v2"
    helper = root / "lib/sysguard/sysguard-platform.py"
    script.parent.mkdir()
    helper.parent.mkdir(parents=True)
    script.write_text(source)
    lib=ROOT/"usr/local/lib/sysguard"
    shutil.copyfile(lib/"sysguard-config.py",helper.parent/"sysguard-config.py")
    # Use the actual parser without allowing the fixture to read live configuration.
    (helper.parent/"sysguard-audit-plan.py").write_text(
        'import sys,runpy,pathlib\nm=runpy.run_path(str(pathlib.Path(__file__).with_name("sysguard-config.py")))\n'
        'try: m["parse_cli"](sys.argv[2:])\nexcept m["UsageError"]: sys.exit(2)\n')
    (helper.parent/"sysguard-config-preflight.py").write_text(
        'import sys,runpy,pathlib\nm=runpy.run_path(str(pathlib.Path(__file__).with_name("sysguard-config.py")))\n'
        'try: m["parse_cli"](["--doctor",*sys.argv[1:]])\nexcept m["UsageError"]: sys.exit(2)\n')
    helper.write_text('import sys\nprint("HELPER", sys.argv[1])\n')
    doctor=helper.with_name("sysguard-doctor.py")
    doctor.write_bytes(helper.read_bytes())
    for opt in ("--system-info", "--doctor"):
        r = bash(script, opt)
        check(opt + " prima di root, lock e log", r.returncode == 0 and r.stdout.strip() == "HELPER " + opt + ("\nEsito Doctor: 0" if opt=="--doctor" else ""))
    for code in (1, 10, 2):
        doctor.write_text(f"raise SystemExit({code})\n")
        check(f"Propagazione codice {code}", bash(script, "--doctor").returncode == code)
    doctor.unlink()
    r = bash(script, "--doctor")
    check("Helper mancante: errore esplicito", r.returncode == 1 and "non disponibile" in r.stderr)
    check("Argomento aggiuntivo rifiutato", bash(script, "--doctor", "extra").returncode == 2)
    r = bash(script, "--help")
    check("Help: entrambe le opzioni e nuova versione", r.returncode == 0 and all(x in r.stdout for x in ("--system-info", "--doctor")) and r.stdout.splitlines()[0:1] == ["SYSGuard v2.4.5"])
    check("Opzione sconosciuta rifiutata", bash(script, "--inesistente").returncode == 2)
    for opt in ("--check", "--offline", "--init", "--update", "--compare", "--promote", "--rkhunter-propupd", "--rkhunter", "--debsecan", "--vulnerabilities", "--vulnerabilities-all", "--oval", "--lynis"):
        check(opt + " conserva percorso protetto", bash(script, opt).returncode == 77)
    for opt in ("--oval","--vulnerabilities-all"):
        check(opt+" compat: conserva percorso protetto",
              bash(script,opt,"--allow-debian-feed-time-anomaly").returncode==77)
    for opt in ("--check","--offline","--debsecan","--vulnerabilities"):
        check(opt+" compat: argomento vietato",
              bash(script,opt,"--allow-debian-feed-time-anomaly").returncode==2)

for prefix, expected in (("--sys", "--system-info"), ("--doc", "--doctor"), ("--deb", "--debsecan"), ("--vul", "--vulnerabilities\n--vulnerabilities-all"), ("--ov", "--oval")):
    r = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c",
        'source "$1"; COMP_WORDS=(sysguard-v2 "$2"); COMP_CWORD=1; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',
        "bash", str(COMPLETION), prefix], capture_output=True, text=True)
    check("Completion " + prefix, r.returncode == 0 and r.stdout.strip() == expected)
for opt, expected in (("--oval","--allow-debian-feed-time-anomaly"),("--vulnerabilities-all","--allow-debian-feed-time-anomaly"),("--check","")):
    r = subprocess.run(["/bin/bash", "--noprofile", "--norc", "-c",
        'source "$1"; COMP_WORDS=(sysguard-v2 "$2" "--allow"); COMP_CWORD=2; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',
        "bash", str(COMPLETION), opt],capture_output=True,text=True)
    check("Completion flag "+opt,r.returncode==0 and r.stdout.strip()==expected)
print("=" * 60)
print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed + failed}")
print("=" * 60)
sys.exit(bool(failed))
