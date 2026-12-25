#!/usr/bin/python3
"""Offline, fixture-only C5 aggregate gate. No production deployment."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
REQUIRED=[
    ("Piattaforma","sysguard-run-platform-tests.py",608,"platform"),
    ("Storico","run-historical-regression.py",410,"historical"),
    ("Configurazioni","run-config-tests.py",194,"config"),
    ("Inventario AIDE","sysguard-test-aide-inventory.py",31,"unittest"),
    ("Colori","sysguard-test-colors.py",25,"unittest"),
    ("Diagnostica colori","sysguard-test-diagnostic-colors.py",14,"unittest"),
    ("Normalizzazione log Lynis","sysguard-test-lynis-log-normalize.py",14,"unittest"),
    ("Modello report","report-lab/sysguard-test-report-model.py",31,"unittest"),
    ("Renderer report","report-lab/sysguard-test-report-render.py",24,"unittest"),
    ("Pubblicatore report","report-lab/sysguard-test-report-publisher.py",38,"unittest"),
    ("Report offline","sysguard-test-offline-report.py",17,"unittest"),
    ("Report online","sysguard-test-online-report.py",21,"unittest"),
    ("Report combinato","sysguard-test-combined-report.py",21,"unittest"),
    ("Report CLI","sysguard-test-report-cli.py",40,"unittest"),
    ("Report JSON","sysguard-test-report-json.py",13,"unittest"),
    ("Consolidamento","sysguard-test-consolidation.py",13,"unittest"),
    ("Comando versione","sysguard-test-version.py",10,"unittest"),
    ("Identita operatore report","sysguard-test-report-operator.py",18,"unittest"),
    ("Percorsi report operatore","sysguard-test-report-operator-path.py",22,"unittest"),
    ("Privilegi e pubblicazione operatore","sysguard-test-report-operator-publish.py",23,"unittest"),
    ("Archivio dettagli scanner","sysguard-test-detail-store.py",24,"unittest"),
    ("Riepiloghi dettagli scanner","sysguard-test-detail-summary.py",21,"unittest"),
    ("Manifest sviluppo e base release","sysguard-test-release-manifests.py",6,"unittest"),
    ("Contratto dipendenze","dependency-lab/test-dependencies.py",31,"unittest"),
    ("Probe dipendenze","dependency-lab/test-dependency-probe.py",39,"unittest"),
    ("Doctor","dependency-lab/test-doctor-lab.py",33,"unittest"),
    ("Preflight dipendenze (contratto)","dependency-lab/test-dependency-plan.py",36,"unittest"),
    ("Raccolta dipendenze audit","dependency-lab/test-audit-dependencies.py",28,"unittest"),
    ("Dispatch preflight dipendenze","dependency-lab/test-audit-dependency-dispatch.py",14,"unittest"),
    ("Contratto piano risoluzione","dependency-lab/test-repair-plan.py",26,"unittest"),
    ("Metadati locali pacchetti","dependency-lab/test-package-metadata.py",36,"unittest"),
    ("Doctor piano consultivo","dependency-lab/test-doctor-plan.py",17,"unittest"),
    ("Proiezione payload Debian","packaging/test-layout.py",17,"unittest"),
    ("Pacchetto Debian","packaging/test-deb.py",18,"unittest"),
    ("Classificatore TEMP","vulnerability-lab/test-debsecan-temp.py",17,"unittest"),
    ("Correlazione TEMP","vulnerability-lab/test-correlate-temp.py",21,"unittest"),
    ("Report TEMP","vulnerability-lab/test-report-temp.py",18,"unittest"),
]
OPTIONAL=("Schema JSON (sviluppo)","sysguard-test-report-schema.py",15,"schema")

def verified_output(output,rc,expected,kind):
    if rc!=0: return False
    if kind=="platform":
        patterns=[(r"^SUITE SUPERATE:\s*11$",1),(r"^SUITE FALLITE:\s*0$",1),(r"^SUITE TOTALI:\s*11$",1),
                  (rf"^TEST SUPERATI:\s*{expected}$",1),(r"^TEST FALLITI:\s*0$",1),(rf"^TEST TOTALI:\s*{expected}$",1)]
    elif kind=="historical":
        patterns=[(r"^SUITE SUPERATE: 8/8$",1),(r"^TEST FALLITI: 0$",1),
                  (rf"^TEST SUPERATI: {expected}$",1),(rf"^TEST TOTALI ESEGUITI: {expected}/{expected}$",1)]
    elif kind=="config":
        patterns=[(rf"^SUITE SUPERATE: 11/11; TEST SUPERATI: {expected}/{expected}$",1)]
    elif kind=="schema":
        patterns=[(rf"^Totale: {expected}/{expected}$",1),(r"^\[PASS\] ",expected)]
    elif kind=="unittest":
        patterns=[(rf"^Ran {expected} tests? in ",1),(r"^OK$",1)]
        if re.search(r"\.\.\. (?:skipped|expected failure|unexpected success)(?:\s|$)",output,re.M):
            return False
    else:
        return False
    return all(len(re.findall(p,output,re.M))==n for p,n in patterns)

def run_one(suite,run,env):
    label,path,count,kind=suite
    try:
        proc=subprocess.run(["/usr/bin/python3","-I",str(ROOT/path)],cwd=run,env=env,
                            stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=600)
        output=proc.stdout
        ok=verified_output(output,proc.returncode,count,kind)
        rc=str(proc.returncode)
    except (OSError,subprocess.SubprocessError) as exc:
        output=str(exc)+"\n"; ok=False; rc="non disponibile"
    log=run/(Path(path).stem+".log")
    log.write_text(output)
    print(f"[{'PASS' if ok else 'FAIL'}] {label}: {count if ok else 0}/{count} - codice {rc}",flush=True)
    if not ok:
        print(f"  Dettagli: {log}",flush=True)
    return ok

def main():
    if len(sys.argv)!=1:
        print("Uso: sysguard-run-consolidation.py",file=sys.stderr); return 2
    os.umask(0o077)
    run=Path(tempfile.mkdtemp(prefix="sysguard-c5."))
    tmp=run/"tmp"; tmp.mkdir(mode=0o700)
    env=dict(os.environ,PATH="/usr/bin:/bin",LC_ALL="C",TMPDIR=str(tmp),PYTHONDONTWRITEBYTECODE="1")
    for key in ("BASH_ENV","ENV","PYTHONPATH","PYTHONHOME"):
        env.pop(key,None)
    print("Directory collaudo:",run,flush=True)
    print("Perimetro: fixture offline; nessuno scanner reale; nessun deploy.",flush=True)
    results=[run_one(s,run,env) for s in REQUIRED]
    passed=sum(s[2] for s,ok in zip(REQUIRED,results) if ok)
    total=sum(s[2] for s in REQUIRED)
    probe=subprocess.run(["/usr/bin/python3","-I","-c","import jsonschema"],
                         cwd=run,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    schema_ok=True
    if probe.returncode==0:
        schema_ok=run_one(OPTIONAL,run,env)
        schema_status="PASS" if schema_ok else "FAIL"
    else:
        schema_status="NOT_RUN (dipendenza sviluppo non disponibile)"
    print("="*60)
    print("SYSGUARD - CONSOLIDAMENTO OFFLINE v2.4.5")
    print(f"GRUPPI SUPERATI: {sum(results)}/{len(REQUIRED)}")
    print(f"CASI IN GRUPPI SUPERATI: {passed}/{total}")
    print(f"GRUPPI FALLITI: {len(REQUIRED)-sum(results)}")
    print("Conteggi cumulativi, gruppi sovrapposti; non sono test unici.")
    print("Schema JSON opzionale:",schema_status)
    print("V01 Lynis reale e audit operativi: non inclusi.")
    print("Log:",run)
    print("="*60)
    return int(not all(results) or not schema_ok)
if __name__=="__main__":
    sys.exit(main())
