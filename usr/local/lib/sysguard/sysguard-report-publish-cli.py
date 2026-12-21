#!/usr/bin/python3
"""C4 private snapshot transport and publication after cleanup/lock release."""
import json
import os
from pathlib import Path
import runpy
import stat
import sys

HERE=Path(__file__).resolve().parent
P=runpy.run_path(str(HERE/"sysguard-report-publisher.py"))
R=P["R"]
Error=P["PublicationError"]
LIMIT=1024*1024

def unique(items):
    result={}
    for k,v in items:
        if k in result: raise ValueError("chiave duplicata")
        result[k]=v
    return result

def parse(data):
    if not data or len(data)>LIMIT:
        raise ValueError("snapshot non valido")
    report=R["verified"](json.loads(data,object_pairs_hook=unique))
    if "finalization" in report: raise ValueError("snapshot gia finalizzato")
    return report

def read_snapshot(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise ValueError("snapshot non privato")
        return parse(f.read(LIMIT+1))

def finalize(report,audit_rc,process_rc,cleanup,lock):
    if audit_rc not in (0,1,10) or process_rc not in (0,1,10) or report["summary"]["exit_code"]!=audit_rc:
        raise ValueError("snapshot/esito audit incoerente")
    result=dict(report,finalization={"cleanup":cleanup,"lock":lock,"process_exit_if_saved":process_rc})
    return R["verified"](result)

def main(args):
    try:
        if len(args)==2 and args[0]=="validate":
            if args[1]: P["split_absolute"](args[1])
            return 0
        if len(args)==2 and args[0]=="read-snapshot":
            report=read_snapshot(args[1])
            print(json.dumps(report,ensure_ascii=True,separators=(",",":")))
            return 0
        if len(args)==7 and args[0]=="publish":
            _,destination,fmt,audit_rc,process_rc,cleanup,lock=args
            report=parse(sys.stdin.buffer.read(LIMIT+1))
            report=finalize(report,int(audit_rc),int(process_rc),cleanup,lock)
            path=P["publish"](report,destination or None,fmt=fmt)
            print(f"[OK] Report {fmt.upper()} pubblicato: "+path)
            return 0
        return 2
    except Error as exc:
        print("[ERROR] "+str(exc),file=sys.stderr)
        return 2
    except (OSError,ValueError,TypeError):
        print("[ERROR] Snapshot report non verificabile o non pubblicabile.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
