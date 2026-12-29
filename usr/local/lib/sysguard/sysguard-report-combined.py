#!/usr/bin/python3
"""C2b2b: join the two validated event streams; preflight and single audits."""
from pathlib import Path
import platform
import runpy
import socket
import sys
import uuid

HERE=Path(__file__).resolve().parent
O=runpy.run_path(str(HERE/"sysguard-report-offline.py"))
V=runpy.run_path(str(HERE/"sysguard-report-online.py"))
M=O["M"]; R=O["R"]; C=O["C"]; require=M["require"]; number=O["number"]
LOCAL=("aide","rkhunter","lynis")
ONLINE=("debsecan","oval","cve_correlation")
MODES=M["MODES"]

def omitted(module,status,reason):
    return V["omitted"](module,status,reason)

def preflight_rows(mode):
    selected={
        "check":set(LOCAL)|{"debsecan","oval"},
        "offline":set(LOCAL),
        "check-hardening":{"rkhunter","lynis"},
        "aide":{"aide"},
        "lynis":{"lynis"}, "rkhunter":{"rkhunter"},
        "debsecan":{"debsecan"}, "oval":{"oval"},
        "vulnerabilities":{"debsecan","oval"},
        "vulnerabilities-all":set(ONLINE),
    }[mode]
    rows=[]
    for module in M["MODULES"]:
        if module not in selected:
            rows.append(omitted(module,"NOT_REQUESTED","Fuori dal perimetro richiesto."))
        else:
            reason="Preflight globale fallito; nessuno scanner avviato."
            if module in ("debsecan","oval") and mode in ("check","vulnerabilities","vulnerabilities-all"):
                reason+=" Selezione/applicabilita del backend non verificata."
            rows.append(omitted(module,"NOT_RUN",reason))
    return rows

def full_rows(local,online,backend,actual):
    require(backend in ("","none","debsecan","oval"),"backend non valido")
    rows=O["decode"](local,include_omitted=False)
    found=V["decode"](online)
    require(set(found)<={"debsecan","oval"} and len(found)<=1,"backend automatico incoerente")
    require(not found or (backend=="debsecan" or backend=="oval" and set(found)=={"oval"}),"backend fuori perimetro")
    row_errors=sum(r["status"]=="ERROR" for r in rows+list(found.values()))
    row_skips=sum(r["status"]=="SKIPPED" for r in rows+list(found.values()))
    global_errors=actual["errors"]-row_errors
    global_skipped=actual["skipped"]-row_skips
    require(global_errors>=0 and global_skipped in (0,1),"contatori globali incoerenti")
    if found:
        require(global_skipped==0,"backend scelto con salto globale")
        select_error=0
    elif global_skipped:
        require(backend=="none","salto globale incoerente")
        select_error=0
    else:
        select_error=1
    coverage_error=int(not select_error and not any(r["status"] in ("OK","WARNING","ERROR") for r in rows+list(found.values())))
    require(global_errors==select_error+coverage_error,"errore/coverage globale incoerente")
    for module in ONLINE:
        if module in found:
            rows.append(found[module])
        elif module=="cve_correlation":
            rows.append(omitted(module,"NOT_REQUESTED","Non richiesta dalla selezione automatica del backend."))
        elif backend=="oval" and module=="debsecan":
            rows.append(omitted(module,"NOT_APPLICABLE","debsecan non applicabile alla piattaforma."))
        elif not found and global_skipped:
            rows.append(omitted(module,"NOT_REQUESTED","Nessun backend verificato; controllo vulnerabilita saltato (evento globale)."))
        elif not found:
            rows.append(omitted(module,"NOT_RUN","Selezione backend non completata; consultare il log."))
        else:
            rows.append(omitted(module,"NOT_REQUESTED","Backend non selezionato."))
    return rows,global_errors,global_skipped

def build(local,online,started,version,log,mode,backend,actual,*,ended=None,host=None,os_info=None,arch=None,run_id=None):
    require(mode in MODES,"modalita non valida")
    preflight=backend=="preflight"
    global_skipped=0
    if preflight:
        require(not local and not online,"eventi presenti dopo preflight fallito")
        rows=preflight_rows(mode)
        global_errors=1
    elif mode=="check":
        rows,global_errors,global_skipped=full_rows(local,online,backend,actual)
    elif mode=="check-hardening":
        require(not online and not backend,"eventi online fuori perimetro")
        selected=O["decode"](local,modules=("rkhunter","lynis"),include_omitted=False)
        by_module={r["module"]:r for r in selected}
        rows=[by_module[m] if m in by_module else
              omitted(m,"NOT_REQUESTED","Fuori dal perimetro hardening.")
              for m in M["MODULES"]]
        global_errors=int(not any(r["status"] in ("OK","WARNING","ERROR")
                                  for r in selected))
    elif mode in ("aide","lynis","rkhunter"):
        require(not online and not backend,"eventi online fuori perimetro")
        selected=O["decode"](local,modules=(mode,),include_omitted=False)[0]
        rows=[selected if m==mode else omitted(m,"NOT_REQUESTED","Fuori dal perimetro richiesto.") for m in M["MODULES"]]
        global_errors=0
    else:
        raise M["ContractError"]("modalita non gestita dal renderer combinato")
    end_utc,end_ns=ended if ended is not None else O["clock"]()
    start_utc,start_ns=started
    require(type(start_ns) is int and 0<=start_ns<=end_ns,"tempo monotono incoerente")
    if preflight:
        end_utc=start_utc; end_ns=start_ns
    if os_info is None:
        try: os_info=platform.freedesktop_os_release()
        except OSError: os_info={}
    p=dict(id=os_info.get("ID"),version=os_info.get("VERSION_ID"),codename=os_info.get("VERSION_CODENAME"),arch=arch or platform.machine())
    s=M["snapshot"](run_id=run_id or uuid.uuid4().hex,host=host or socket.gethostname(),mode=mode,log_path=log,records=rows,
                    sysguard_version=version,platform=p,started_utc=start_utc,finished_utc=end_utc,
                    duration_ms=(end_ns-start_ns)//1_000_000,global_errors=global_errors,global_skipped=global_skipped,preflight_failed=preflight)
    require(s["summary"]["counters"]==actual,"contatori storici discordanti")
    return s

def read_stream(path):
    if not path: return b""
    with open(path,"rb") as f: return f.read(65537)

def main(args):
    try:
        require(len(args) in (15,16) and args[0]=="render","invocazione non valida")
        snapshot_path=args[-1] if len(args)==16 else ""
        if len(args)==16: args=args[:-1]
        _,mode,local,online,start,version,log,backend,*rest=args
        start_utc,mono=start.split()
        require(mono.isascii() and mono.isdigit() and len(mono)<=24,"clock non valido")
        actual=dict(zip(M["COUNTERS"],map(number,rest[:5])))
        color,orange=rest[5:]
        require(color in ("0","1") and orange in ("93","38;5;208"),"colori non validi")
        result=build(read_stream(local),read_stream(online),(start_utc,int(mono)),version,log,mode,backend,actual)
        O["save_snapshot"](result,snapshot_path)
        R["render"](result,C["renderer"](color=="1",False,orange))
        return 0
    except (OSError,ValueError,TypeError):
        print("[ERROR] Modello report combinato non verificabile.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
