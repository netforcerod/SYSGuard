#!/usr/bin/python3
"""C2b2a: validated per-scan evidence summaries and vulnerability report."""
from pathlib import Path
import platform
import re
import runpy
import socket
import sys
import uuid

HERE=Path(__file__).resolve().parent
O=runpy.run_path(str(HERE/"sysguard-report-offline.py"))
M=O["M"]; R=O["R"]; C=O["C"]
require=M["require"]; number=O["number"]; ContractError=M["ContractError"]

FIELDS={
 "debsecan":{"raw_findings":"Segnalazioni complessive","unique_cves":"CVE univoche","unique_temp_ids":"TEMP univoci","temp_findings":"Segnalazioni TEMP","report":"  REPORT","review":"  REVIEW","ignore":"  IGNORE"},
 "oval":{"feed_definitions":"Definizioni feed"},
 "cve_correlation":{"unique_debsecan":"CVE univoche debsecan","unique_temp_ids":"TEMP univoci debsecan","temp_findings":"Segnalazioni TEMP debsecan","unique_oval":"CVE univoche OVAL","common":"CVE comuni","only_debsecan":"CVE solo debsecan","only_oval":"CVE solo OVAL","union":"CVE univoche complessive"}
}
MODES={"debsecan","oval","vulnerabilities","vulnerabilities-all"}

def metrics(module,lines):
    require(module in FIELDS,"motore non valido")
    labels={v:k for k,v in FIELDS[module].items()}
    values={}; positive={}; group=None
    for line in lines:
        # Only exact canonical lines in the private, current helper output.
        line=line.rstrip("\r\n")
        match=re.fullmatch(r"([^:]+):[ \t]+([0-9]{1,12})",line)
        if not match:
            require(not any(line.startswith(label+":") for label in labels), "metrica malformata")
            continue
        label,value=match.groups()
        if label in labels:
            key=labels[label]
            require(key not in values,"metrica duplicata")
            values[key]=number(value)
        if module=="oval":
            if label in ("Definizioni patch","Definizioni vulnerability"):
                group=label
                require(group not in positive,"classe OVAL duplicata")
                positive[group]=None
            elif label=="  true" and group:
                require(positive[group] is None,"positivi OVAL duplicati")
                positive[group]=number(value)
    optional = M["TEMP_KEYS"] if module in ("debsecan","cve_correlation") else set()
    require(set(FIELDS[module])-optional <= set(values) <= set(FIELDS[module]),"metriche mancanti")
    if module=="oval":
        require("Definizioni patch" in positive and all(v is not None for v in positive.values()),"classi OVAL mancanti")
        values["positive_definitions"]=sum(positive.values())
    M["validate_metrics"](module,values)
    return values

def decode(data):
    require(len(data)<=65536 and (not data or data.endswith(b"\0")),"trasporto non valido")
    fields=data[:-1].decode("utf-8").split("\0") if data else []
    result={}; pos=0
    while pos<len(fields):
        require(pos+12<=len(fields),"evento incompleto")
        module,started,reason,native,helper,override,ok,warn,err,skip,feed,n=fields[pos:pos+12]
        pos+=12
        require(module in FIELDS and module not in result and started in ("0","1"),"evento non valido")
        ok,warn,err,skip,feed,n=map(number,(ok,warn,err,skip,feed,n))
        require(n%2==0 and n<=2*len(FIELDS[module])+ (2 if module=="oval" else 0) and pos+n<=len(fields),"numero metriche incoerente")
        values={}
        for i in range(pos,pos+n,2):
            key=fields[i]; require(key not in values,"metrica duplicata")
            values[key]=number(fields[i+1])
        pos+=n
        outcome=(ok,warn,err,skip)
        if module=="cve_correlation" and override in ("OK","NOT_RUN"):
            require(sum(outcome)==0 and feed==0,"delta correlazione incoerente")
            status=override
        else:
            require(not override and sum(outcome)==1 and all(v in (0,1) for v in outcome),"delta contatori non rappresentabile")
            status=("OK","WARNING","ERROR","SKIPPED")[outcome.index(1)]
        require(feed in (0,1) and (not feed or module=="oval"),"riserva incoerente")
        r=dict(module=module,status=status,started=started=="1",reason=reason,
               assurance="reserve" if feed else "normal" if status in ("OK","WARNING") else "not_assessed",
               metrics=values)
        if native: r["native_exit"]=number(native)
        if helper: r["helper_exit"]=number(helper)
        M["validate_record"](r)
        if module=="oval" and status in ("OK","WARNING") and "positive_definitions" in values:
            require((values["positive_definitions"]>0)==(status=="WARNING"),"positivi OVAL discordanti")
        if module=="debsecan" and status in ("OK","WARNING") and all(k in values for k in ("report","review")):
            require((values["report"]+values["review"]>0)==(status=="WARNING"),"azioni debsecan discordanti")
        if module=="cve_correlation" and status=="OK":
            require(r.get("helper_exit") in (0,10),"codice correlazione incoerente")
        result[module]=r
    return result

def omitted(module,status,reason):
    return dict(module=module,status=status,started=False,reason=reason,assurance="not_assessed",metrics={})

def build(data,started,version,log,mode,backend,actual,*,ended=None,host=None,os_info=None,arch=None,run_id=None):
    require(mode in MODES and backend in ("","none","debsecan","oval"),"modalita/backend non valido")
    found=decode(data)
    if mode=="debsecan": expected={"debsecan"} if backend=="debsecan" else set()
    elif mode=="oval": expected={"oval"} if backend in ("debsecan","oval") else set()
    elif mode=="vulnerabilities-all": expected={"debsecan","oval","cve_correlation"} if backend=="debsecan" else {"oval"} if backend=="oval" else set()
    else: expected={"debsecan","oval"} if backend=="debsecan" else {"oval"} if backend=="oval" else set()
    require(set(found)<=expected,"motore fuori perimetro")
    if mode=="vulnerabilities" and backend=="debsecan":
        require(len(found)<=1,"backend automatico multiplo")
        if found: expected=set(found)
    row_errors=sum(r["status"]=="ERROR" for r in found.values())
    global_errors=actual["errors"]-row_errors
    require(global_errors in (0,1) and not (global_errors and found),"errore globale incoerente")
    rows=[]
    for module in M["MODULES"]:
        if module in found: rows.append(found[module]); continue
        if module in ("aide","rkhunter","lynis"):
            status,reason="NOT_REQUESTED","Fuori dal perimetro vulnerabilita richiesto."
        elif backend=="oval" and module=="debsecan":
            status,reason="NOT_APPLICABLE","debsecan non applicabile alla piattaforma."
        elif backend=="oval" and module=="cve_correlation" and mode=="vulnerabilities-all":
            status,reason="NOT_APPLICABLE","Un solo backend applicabile alla piattaforma."
        elif module in expected or ((not backend or backend=="none") and module in
                    ({"debsecan"} if mode=="debsecan" else {"oval"} if mode=="oval" else
                     {"debsecan","oval","cve_correlation"} if mode=="vulnerabilities-all" else {"debsecan","oval"})):
            require(global_errors>0,"motore previsto assente")
            status,reason="NOT_RUN","Selezione backend non completata; consultare il log."
        else:
            status,reason="NOT_REQUESTED","Backend non selezionato."
        rows.append(omitted(module,status,reason))
    if "cve_correlation" in found and found["cve_correlation"]["status"]=="OK":
        require(all(found.get(k,{}).get("status") in ("OK","WARNING") for k in ("debsecan","oval")),"correlazione senza risultati")
    end_utc,end_ns=ended if ended is not None else O["clock"]()
    start_utc,start_ns=started
    require(type(start_ns) is int and 0<=start_ns<=end_ns,"tempo monotono incoerente")
    if os_info is None:
        try: os_info=platform.freedesktop_os_release()
        except OSError: os_info={}
    p=dict(id=os_info.get("ID"),version=os_info.get("VERSION_ID"),codename=os_info.get("VERSION_CODENAME"),arch=arch or platform.machine())
    s=M["snapshot"](run_id=run_id or uuid.uuid4().hex,host=host or socket.gethostname(),mode=mode,log_path=log,records=rows,
                    sysguard_version=version,platform=p,started_utc=start_utc,finished_utc=end_utc,
                    duration_ms=(end_ns-start_ns)//1_000_000,global_errors=global_errors)
    require(s["summary"]["counters"]==actual,"contatori storici discordanti")
    return s

def main(args):
    try:
        if len(args)==3 and args[0]=="metrics":
            _,module,path=args
            with open(path,encoding="utf-8",errors="strict") as f: values=metrics(module,f)
            print(" ".join(f"{k} {v}" for k,v in values.items()))
            return 0
        require(len(args) in (14,15) and args[0]=="render","invocazione non valida")
        snapshot_path=args[-1] if len(args)==15 else ""
        if len(args)==15: args=args[:-1]
        _,file,start,version,log,mode,backend,*rest=args
        start_utc,mono=start.split()
        require(mono.isascii() and mono.isdigit() and len(mono)<=24,"clock non valido")
        actual=dict(zip(M["COUNTERS"],map(number,rest[:5])))
        color,orange=rest[5:]
        require(color in ("0","1") and orange in ("93","38;5;208"),"colori non validi")
        with open(file,"rb") as f: data=f.read(65537)
        result=build(data,(start_utc,int(mono)),version,log,mode,backend,actual)
        O["save_snapshot"](result,snapshot_path)
        R["render"](result,C["renderer"](color=="1",False,orange))
        return 0
    except (OSError,ValueError,TypeError):
        print("[ERROR] Modello report vulnerabilita non verificabile.",file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
