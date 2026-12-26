#!/usr/bin/python3
"""Esegue le quattro suite DEV, con aggregazione e rilevamento dei fallimenti."""
from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
script = root / "usr/local/bin/sysguard-v2"
suites = [
    ("Piattaforma", ["/usr/bin/python3", "-I", str(root/"tests/platform/sysguard-test-platform.py")]),
    ("Integrazione CLI", ["/usr/bin/python3", "-I", str(root/"tests/platform/sysguard-test-platform-integration.py")]),
    ("Moduli e backend", ["/usr/bin/python3", "-I", str(root/"tests/platform/sysguard-test-optional-modules.py")]),
    ("Motore OVAL", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-oval.py")]),
    ("Metadati temporali OVAL", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-oval-time.py")]),
    ("Copertura OVAL", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-oval-coverage.py")]),
    ("Correlatore", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-correlate.py")]),
    ("Classificatore", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-debsecan-classifier.py"), str(root/"usr/local/lib/sysguard/debsecan-classifier.py")]),
    ("Integrazione motori e correlazione", ["/usr/bin/python3", "-I", str(root/"tests/vulnerability/sysguard-test-vulnerability-integration.py")]),
    ("Codici di uscita", ["/bin/bash", str(root/"tests/cli/sysguard-test-exit-status-v3.sh"), str(script)]),
    ("Rkhunter: completamento e warning", ["/bin/bash", str(root/"tests/rkhunter/sysguard-test-rkhunter-v3.sh"), str(script)]),
]
total = passed = failed = good = 0
for name, argv in suites:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=180, cwd=root)
        counts = [re.findall(r"^TEST "+key+r":\s*(\d+)\s*$",p.stdout,re.M)
                  for key in ("SUPERATI","FALLITI","TOTALI")]
        valid = all(len(c)==1 for c in counts)
        nums = [int(c[0]) for c in counts] if valid else [0,0,0]
        if valid and nums[0]+nums[1]==nums[2] and nums[2]>0:
            passed+=nums[0]; failed+=nums[1];total+=nums[2]
            ok=p.returncode==0 and nums[1]==0
        else:
            ok=False
        good += bool(ok)
        print(f"[{'PASS' if ok else 'FAIL'}] {name}: {nums[0]}/{nums[2]} - codice {p.returncode}")
        if not ok:
            print(p.stdout, p.stderr)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"[FAIL] {name}: {exc}")
print("="*60)
print("SYSGUARD - RIEPILOGO SUITE PIATTAFORMA")
print("="*60)
print(f"SUITE SUPERATE: {good}\nSUITE FALLITE:  {len(suites)-good}\nSUITE TOTALI:   {len(suites)}")
print(f"TEST SUPERATI:  {passed}\nTEST FALLITI:   {failed}\nTEST TOTALI:    {total}")
print("="*60)
sys.exit(int(good!=len(suites)))
