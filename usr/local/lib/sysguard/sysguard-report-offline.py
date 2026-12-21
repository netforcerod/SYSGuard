#!/usr/bin/python3
"""C2b1: consume private NUL events, reconcile historical counters, render."""
from datetime import datetime, timezone
import os
import json
import stat
from pathlib import Path
import platform
import re
import runpy
import socket
import sys
import time
import uuid

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"sysguard-report-model.py"))
R=runpy.run_path(str(HERE/"sysguard-report-render.py"))
C=runpy.run_path(str(HERE/"sysguard-console.py"))
require=M["require"]
ContractError=M["ContractError"]

def number(s):
    require(isinstance(s,str) and re.fullmatch(r"[0-9]{1,12}",s) is not None,"numero non valido")
    return int(s)

def decode(data, modules=("aide","rkhunter","lynis"), include_omitted=True):
    require(len(data)<=65536 and data.endswith(b"\0"),"trasporto non valido")
    items=data[:-1].decode("utf-8").split("\0")
    result=[]
    pos=0
    for expected in modules:
        require(pos+12<=len(items),"evento incompleto")
        module,conf,started,reason,native,helper,extra,ok,warn,err,skip,n=items[pos:pos+12]
        pos+=12
        require(module==expected and started in ("0","1"),"evento non valido")
        extra,ok,warn,err,skip,n=map(number,(extra,ok,warn,err,skip,n))
        require(n%2==0 and n<=12 and pos+n<=len(items),"metriche incoerenti")
        metrics={}
        for i in range(pos,pos+n,2):
            key=items[i]
            require(key not in metrics,"metrica duplicata")
            metrics[key]=number(items[i+1])
        pos+=n
        outcome=(ok-extra,warn,err,skip)
        require(extra<=1 and all(v in (0,1) for v in outcome) and sum(outcome)==1,"delta contatori non rappresentabile")
        status=("OK","WARNING","ERROR","SKIPPED")[outcome.index(1)]
        record=dict(module=module,status=status,started=started=="1",reason=reason,
                    assurance="normal" if status in ("OK","WARNING") else "not_assessed",
                    configuration=conf,metrics=metrics,legacy_config_ok=extra)
        # A non-valid Lynis report can produce a historical warning without evidence.
        if module=="lynis" and status=="WARNING" and not metrics:
            record["assurance"]="not_assessed"
        if native: record["native_exit"]=number(native)
        if helper: record["helper_exit"]=number(helper)
        M["validate_record"](record)
        result.append(record)
    require(pos==len(items),"eventi aggiuntivi")
    for module in (("debsecan","oval","cve_correlation") if include_omitted else ()):
        result.append(dict(module=module,status="NOT_REQUESTED",started=False,reason="Escluso dalla modalita offline.",assurance="not_assessed",metrics={}))
    return result

def clock():
    return datetime.now(timezone.utc).isoformat(),time.monotonic_ns()

def build(data,started,version,log,actual,*,ended=None,host=None,os_info=None,arch=None,run_id=None):
    rows=decode(data)
    # Coverage failure is a global event, not an extra scanner error.
    # This is the only expected global event inside the offline dispatch.
    global_errors=int(not any(r["status"] in ("OK","WARNING","ERROR") for r in rows))
    end_utc,end_ns=ended if ended is not None else clock()
    start_utc,start_ns=started
    require(type(start_ns) is int and 0<=start_ns<=end_ns,"tempo monotono incoerente")
    if os_info is None:
        try: os_info=platform.freedesktop_os_release()
        except OSError: os_info={}
    p=dict(id=os_info.get("ID"),version=os_info.get("VERSION_ID"),codename=os_info.get("VERSION_CODENAME"),arch=arch or platform.machine())
    s=M["snapshot"](run_id=run_id or uuid.uuid4().hex,host=host or socket.gethostname(),mode="offline",log_path=log,records=rows,
                    sysguard_version=version,platform=p,started_utc=start_utc,finished_utc=end_utc,
                    duration_ms=(end_ns-start_ns)//1_000_000,global_errors=global_errors)
    require(s["summary"]["counters"]==actual,"contatori storici discordanti")
    return s

def save_snapshot(result,path):
    if not path:
        return
    data=json.dumps(R["verified"](result),ensure_ascii=True,separators=(",",":")).encode("ascii")
    require(len(data)<=1024*1024,"snapshot troppo grande")
    fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1,"snapshot non privato")
        os.ftruncate(fd,0)
        view=memoryview(data)
        while view:
            n=os.write(fd,view)
            if n<=0: raise OSError("Scrittura snapshot incompleta")
            view=view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)

def main(args):
    if args==["clock"]:
        now,mono=clock()
        print(now,mono)
        return 0
    try:
        require(len(args) in (12,13) and args[0]=="render","invocazione non valida")
        snapshot_path=args[-1] if len(args)==13 else ""
        if len(args)==13: args=args[:-1]
        _,file,start,version,log,*rest=args
        start_utc,mono=start.split()
        require(mono.isascii() and mono.isdigit() and len(mono)<=24,"clock non valido")
        actual=dict(zip(M["COUNTERS"],map(number,rest[:5])))
        color,orange=rest[5:]
        require(color in ("0","1") and orange in ("93","38;5;208"),"colori non validi")
        with open(file,"rb") as f: data=f.read(65537)
        result=build(data,(start_utc,int(mono)),version,log,actual)
        save_snapshot(result,snapshot_path)
        R["render"](result,C["renderer"](color=="1",False,orange))
        return 0
    except (OSError,ValueError,TypeError) as exc:
        # Never echo untrusted intermediate data onto the terminal.
        print("[ERROR] Modello report offline non verificabile.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
