#!/usr/bin/python3
"""Synthetic preview only; exit status means rendering success, not audit."""
import argparse
import json
import os
from pathlib import Path
import runpy
import sys
HERE=Path(__file__).resolve().parent
R=runpy.run_path(str(HERE/"sysguard-report-render.py"))
CONSOLE=runpy.run_path(str(HERE/"sysguard-console.py"))

def policy(mode,env,tty):
    enabled=mode=="always" or (mode=="auto" and tty and not env.get("NO_COLOR") and env.get("TERM","dumb")!="dumb")
    term=env.get("TERM","")
    orange="38;5;208" if ("256color" in term or "-direct" in term or env.get("COLORTERM") in ("truecolor","24bit")) else "93"
    return enabled,orange

def main():
    parser=argparse.ArgumentParser(description="Anteprima sintetica C2a (nessun audit)")
    parser.add_argument("--scenario",choices=("offline","online","error"),default="online")
    parser.add_argument("--color",choices=("auto","always","never"),default="auto")
    args=parser.parse_args()
    enabled,orange=policy(args.color,os.environ,sys.stdout.isatty())
    try:
        report=json.loads((HERE/("EXAMPLE-"+args.scenario+".json")).read_text())
        print("=== ANTEPRIMA CON DATI SINTETICI - NON E UN AUDIT REALE ===")
        R["render"](report, CONSOLE["renderer"](enabled,False,orange))
    except (OSError,ValueError,TypeError) as exc:
        print("[ERROR] Anteprima non generabile.",file=sys.stderr)
        return 2
    return 0
if __name__=="__main__":
    sys.exit(main())
