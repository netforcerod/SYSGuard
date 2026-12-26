#!/usr/bin/python3
"""Run configuration and dispatcher fixtures without invoking real audits."""
from pathlib import Path
import os, re, subprocess, sys
ROOT = Path(__file__).resolve().parents[2]
tests = ['tests/configuration/sysguard-test-config.py', 'tests/configuration/sysguard-test-preflight.py', 'tests/rkhunter/sysguard-test-rkhunter-config.py', 'tests/lynis/sysguard-test-lynis-config.py', 'tests/aide/sysguard-test-aide-contract.py', 'tests/aide/sysguard-test-aide-store.py', 'tests/aide/sysguard-test-aide-cycle.py', 'tests/configuration/sysguard-test-audit-plan.py', 'tests/configuration/sysguard-test-dispatcher.py']
total = good = 0
env = dict(os.environ, LC_ALL='C', PATH='/usr/bin:/bin')
for k in ('BASH_ENV','ENV'): env.pop(k,None)
for test in tests:
    p = subprocess.run(['/usr/bin/python3','-I',str(ROOT/test)],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=300)
    m = re.search(r'^Ran (\d+) tests? in ',p.stdout,re.M)
    n = int(m.group(1)) if m else 0
    ok = p.returncode == 0 and n > 0
    total += n if ok else 0
    good += ok
    print(f"[{'PASS' if ok else 'FAIL'}] {Path(test).name}: {n} - codice {p.returncode}",flush=True)
    if not ok: print(p.stdout,flush=True)
env['SYS_GUARD_VALIDATOR'] = str(ROOT/'lynis-validator.awk')
for test, expected in [('tests/lynis/sysguard-test-lynis.sh',15),('tests/rkhunter/sysguard-test-rkhunter-v3.sh',28)]:
    p = subprocess.run(['/bin/bash','--noprofile','--norc',str(ROOT/test),str(ROOT/'usr/local/bin/sysguard-v2')],cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=300)
    nums = [re.findall(r'^TEST '+key+r':\s*(\d+)\s*$',p.stdout,re.M) for key in ('SUPERATI','FALLITI','TOTALI')]
    ok = p.returncode == 0 and nums == [[str(expected)],['0'],[str(expected)]]
    total += expected if ok else 0
    good += ok
    print(f"[{'PASS' if ok else 'FAIL'}] {test}: {expected if ok else 0}/{expected} - codice {p.returncode}",flush=True)
    if not ok: print(p.stdout,flush=True)
print(f"SUITE SUPERATE: {good}/{len(tests)+2}; TEST SUPERATI: {total}/194")
sys.exit(0 if good == len(tests)+2 and total == 194 else 1)
