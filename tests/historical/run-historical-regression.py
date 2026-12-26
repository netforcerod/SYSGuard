#!/usr/bin/python3
"""Offline historical fixtures against A4d3 source; no installation."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "90e1490a7b51d3f1fd8110b4820a743f9ac10a371a229a548452e9b41256ae22"
VALIDATOR_DIGEST = "6ca5e147bc0ac45ed751d25781d7d8bb3cc8e88ba21bfdc14765b5acf143c99d"

def main():
    if len(sys.argv) != 1:
        return 2
    validator = ROOT / "lynis-validator.awk"
    if hashlib.sha256(validator.read_bytes()).hexdigest() != VALIDATOR_DIGEST:
        print("SHA256 validatore storico non corrispondente", file=sys.stderr)
        return 2
    os.umask(0o077)
    run = Path(tempfile.mkdtemp(prefix="run-historical."))
    tmp = run / "tmp"
    tmp.mkdir(mode=0o700)
    print("Directory collaudo:", run, flush=True)
    dev = ROOT / "usr/local/bin/sysguard-v2"
    classifier = ROOT / "usr/local/lib/sysguard/debsecan-classifier.py"
    env = dict(os.environ, TMPDIR=str(tmp), SYS_GUARD_VALIDATOR=str(validator), LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
    env.pop("BASH_ENV", None)
    if "ENV" in env:
        env.pop("ENV")
    env["PATH"] = "/usr/bin:/bin"
    py = ["/usr/bin/python3", "-I"]
    sh = ["/bin/bash", "--noprofile", "--norc"]
    suites = [
        ("Classificatore storico", py, "tests/historical/sysguard-test-debsecan-classifier.py", classifier, 133),
        ("debsecan", sh, "tests/historical/sysguard-test-debsecan.sh", dev, 20),
        ("DEV completo AIDE / logging / Lynis", py, "tests/historical/sysguard-test-dev-completo-v2.py", dev, 133),
        ("Codici uscita (21 storici + 1 nuovo)", sh, "tests/cli/sysguard-test-exit-status-v3.sh", dev, 22),
        ("Lock", sh, "tests/historical/sysguard-test-lock.sh", dev, 20),
        ("Validatore Lynis (V01 separato)", sh, "tests/historical/sysguard-test-lynis-validator.sh", None, 39),
        ("Lynis", sh, "tests/lynis/sysguard-test-lynis.sh", dev, 15),
        ("rkhunter", sh, "tests/rkhunter/sysguard-test-rkhunter-v3.sh", dev, 28),
    ]
    good = passed = failures = cases = 0
    lines = []
    for label, interpreter, name, arg, expected in suites:
        argv = interpreter + [str(ROOT/name)] + ([str(arg)] if arg else [])
        try:
            p = subprocess.run(argv, cwd=run, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
            output, rc = p.stdout, p.returncode
        except subprocess.TimeoutExpired as e:
            output, rc = str(e.stdout), 124
        (run/(Path(name).name+".log")).write_text(output)
        matches = [re.findall(r"^TEST "+key+r":\s*(\d+)\s*$", output, re.M) for key in ("SUPERATI","FALLITI","TOTALI")]
        a,b,c = [int(x[0]) for x in matches] if all(len(x)==1 for x in matches) else (0,0,0)
        ok = rc == 0 and (a,b,c) == (expected,0,expected)
        good += ok
        passed += a
        failures += b
        cases += c
        line = f"[{'PASS' if ok else 'FAIL'}] {label}: {a}/{expected} - codice {rc}"
        print(line, flush=True)
        lines.append(line)
    summary = "\n".join(lines + [
        "="*60, "SYSGUARD - NON REGRESSIONE STORICA A4d3",
        f"SUITE SUPERATE: {good}/8", f"TEST SUPERATI: {passed}",
        f"TEST FALLITI: {failures}", f"TEST TOTALI ESEGUITI: {cases}/410",
        "Attesi: 395 casi storici automatizzabili + F01 + 14 nuovi rkhunter.",
        "V01 report Lynis reale: verifica separata, non conteggiata.",
        "Directory collaudo: "+str(run), "="*60])
    (run/"summary.log").write_text(summary+"\n")
    print(summary, flush=True)
    return 0 if (good,passed,failures,cases)==(8,410,0,410) else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError) as e:
        print(e, file=sys.stderr)
        sys.exit(2)
