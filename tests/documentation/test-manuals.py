#!/usr/bin/env python3
"""Read-only validation of the A1 manual pages; no audit or install."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
ROOT = Path(__file__).resolve().parents[2]
MAN = ROOT / "usr/local/share/man"
PAGES = {
    ("1", "sysguard-v2"): {"NOME", "SINTASSI", "DESCRIZIONE", "COMANDI DI AUDIT", "COMANDI DI MANUTENZIONE", "DIAGNOSTICA", "OPZIONI", "PRIVILEGI", "CODICI DI USCITA", "FILE", "ESEMPI", "VEDERE ANCHE"},
    ("5", "sysguard.conf"): {"NOME", "DESCRIZIONE", "PRECEDENZA", "FORMATO", "SEZIONI", "SICUREZZA", "DIAGNOSTICA", "ESEMPI", "VEDERE ANCHE"},
    ("7", "sysguard-aide"): {"NOME", "DESCRIZIONE", "PROFILO LEGACY", "PROFILI ALTERNATIVI", "CICLO DI VITA", "INVENTARIO", "ESEMPI", "VEDERE ANCHE"},
    ("7", "sysguard-report"): {"NOME", "DESCRIZIONE", "FORMATI E DESTINAZIONI", "STATI", "METRICHE", "FINALIZZAZIONE", "ESEMPI", "VEDERE ANCHE"},
}
OPTIONS = """--check --offline --check-hardening --rkhunter --lynis --debsecan --vulnerabilities --vulnerabilities-all --oval --init --update --compare --promote --rkhunter-propupd --system-info --doctor --plan --config-check --list-aide-profiles --verbose --help --version --conf-aide --conf-rkhunter --conf-lynis --allow-debian-feed-time-anomaly --color --report --report-format --report-as --aide-compare --aide-init --aide-list-profiles --aide-promote --aide-update --check-aide --check-config --check-doctor --check-lynis --check-offline --check-rkhunter --check-system-info --check-vulnerability""".split()
MACROS = {"TH","SH","TP","B","BI","BR","I","IR","RI","PP","nf","fi"}
def require(ok, msg):
    if not ok:
        raise ValueError(msg)
def source_checks():
    expected = {MAN / ("man" + sec) / (name + "." + sec) for sec,name in PAGES}
    require(set(p for p in MAN.rglob("*") if p.is_file()) == expected, "Inventario pagine inatteso")
    for (sec,name), sections in PAGES.items():
        p=MAN / ("man"+sec) / (name+"."+sec)
        raw=p.read_bytes()
        s=raw.decode("utf-8")
        require(all(c>=32 or c==10 for c in raw),"Caratteri di controllo: "+name)
        require(s.splitlines()[0].startswith(f".TH {name.upper()} {sec} "), "Intestazione: "+name)
        require({line[4:] for line in s.splitlines() if line.startswith(".SH ")} == sections,"Sezioni: "+name)
        require(s.count(".nf\n")==s.count(".fi\n"),"Blocchi non bilanciati: "+name)
        for line in s.splitlines():
            if line.startswith("."):
                require(line[1:].split()[0] in MACROS,"Macro inattesa: "+line)
        for other_sec, other in PAGES:
            if other!=name:
                require(f".BR {other} ({other_sec})" in s, f"Riferimento mancante: {name} -> {other}")
        print(f"[PASS] Struttura, UTF-8 e riferimenti: {name}({sec})")
    cli=(MAN/"man1/sysguard-v2.1").read_text().replace(r"\-","-")
    for option in OPTIONS:
        require(re.search(r"(?<![\w-])"+re.escape(option)+r"(?![\w-])",cli), "Opzione assente: "+option)
    print(f"[PASS] Copertura CLI: {len(OPTIONS)}/{len(OPTIONS)} opzioni")
def render_checks(required):
    man=shutil.which("man")
    if not man:
        if required: raise ValueError("man non disponibile")
        print("[NOT_RUN] Rendering nativo: man non disponibile")
        return
    env=dict(os.environ,LC_ALL="C.UTF-8",MANWIDTH="105",MANPAGER="cat",PAGER="cat",TERM="dumb")
    for sec,name in PAGES:
        target=MAN/("man"+sec)/(name+"."+sec)
        found=subprocess.run([man,"-M",str(MAN),"-w",sec,name],capture_output=True,text=True,env=env,timeout=30)
        require(found.returncode==0 and Path(found.stdout.strip()).resolve()==target.resolve(),"Ricerca man: "+name+" "+found.stderr)
        rendered=subprocess.run([man,"-M",str(MAN),"-P","cat",sec,name],capture_output=True,text=True,env=env,timeout=30)
        clean=re.sub(r".\x08","",rendered.stdout)
        require(rendered.returncode==0 and len(clean)>300 and "NOME" in clean and "VEDERE ANCHE" in clean,
                "Rendering man: "+name+" "+rendered.stderr)
        require(not rendered.stderr.strip(), "Diagnostica formatter: "+name+" "+rendered.stderr)
        print(f"[PASS] Ricerca e rendering nativo: {name}({sec})")
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--require-render",action="store_true")
    args=parser.parse_args()
    try:
        source_checks()
        render_checks(args.require_render)
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print("[FAIL]",exc,file=sys.stderr)
        return 1
    print("ESITO A1: SUPERATO (perimetro eseguito)")
    return 0
if __name__=="__main__":
    sys.exit(main())
