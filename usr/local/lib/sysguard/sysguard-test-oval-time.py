#!/usr/bin/python3
"""Metadati dalla stessa risposta HTTPS, senza rete; nessuna deroga temporale."""
from contextlib import redirect_stdout
from datetime import datetime, timezone
from email.message import Message
import hashlib
import io
from pathlib import Path
import runpy
import tempfile
from unittest.mock import patch
import sys
import bz2

m=runpy.run_path(str(Path(__file__).with_name("sysguard-oval.py")))
NOW=datetime(2026,12,18,16,49,35,tzinfo=timezone.utc)
HEADERS={"Date":"Fri, 18 Dec 2026 16:49:35 GMT",
         "Last-Modified":"Fri, 18 Dec 2026 15:27:07 GMT"}
FUTURE=["2026-12-18T15:25:54.188-04:00"]
FRESH=["2026-12-18T15:25:54.188Z"]
passed=failed=0
def check(name,fn):
    global passed,failed
    try: ok=bool(fn())
    except Exception as exc:
        ok=False; print(repr(exc))
    print("[PASS]" if ok else "[FAIL]",name)
    passed+=ok;failed+=not ok

def diag(stamps,meta=None):
    out=io.StringIO()
    error=""
    with redirect_stdout(out):
        try: m["report_freshness"](stamps,metadata=meta,now=NOW)
        except m["OvalError"] as exc: error=str(exc)
    return out.getvalue(),error

check("Caso AuditLab: futuro rifiutato con diagnostica",lambda:
      "nel futuro" in diag(FUTURE,HEADERS)[1] and "19:25:54.188000+00:00" in diag(FUTURE,HEADERS)[0])
check("Metadati HTTP non autorizzano timestamp futuro",lambda: bool(diag(FUTURE,HEADERS)[1]))
check("Feed valido accettato",lambda:not diag(FRESH,HEADERS)[1])
check("Feed valido senza header accettato",lambda:not diag(FRESH,{})[1])
check("Timestamp scaduto non autorizzato da Date HTTP",lambda:"scaduto" in diag(["2000-01-01T00:00:00Z"],HEADERS)[1])
check("Timestamp mancante non autorizzato da header",lambda:bool(diag([],HEADERS)[1]))
check("Timestamp duplicato non autorizzato",lambda:bool(diag(FRESH*2,HEADERS)[1]))
check("Last-Modified non valido segnalato",lambda:"Last-Modified assente o non valido" in diag(FRESH,{"Last-Modified":"invalid"})[0])
check("Date GMT valida",lambda:m["http_timestamp"](HEADERS["Date"])==NOW)
check("Date non GMT respinta",lambda:m["http_timestamp"]("Fri, 18 Dec 2026 16:49:35 PST") is None)
check("Header assente",lambda:m["http_timestamp"](None) is None)
check("Header con newline respinto",lambda:m["http_timestamp"](HEADERS["Date"]+"\n[OK]") is None)
check("Metadati escaped nel log",lambda:"\n[ERROR] injection" not in diag(FRESH,{"ETag":"x\n[ERROR] injection"})[0])
check("Scarto HTTP evidenziato",lambda:"Scarto timestamp XML / Last-Modified: 14327 secondi" in diag(FUTURE,HEADERS)[0])
check("Riferimento UTC senza fuso documentato",lambda:"interpretato come UTC" in diag(["2026-12-18T15:25:54"],HEADERS)[0])

class Response(io.BytesIO):
    status=200
    def __init__(self,data,duplicate=False):
        super().__init__(data)
        self.headers=Message()
        for k,v in HEADERS.items(): self.headers[k]=v
        if duplicate: self.headers["Date"]=HEADERS["Date"]
    def geturl(self): return m["feed_url"]("bookworm")
class Opener:
    def __init__(self,response): self.response=response
    def open(self,*a,**kw): return self.response
def fetch_case(duplicate=False):
    data=b"feed bytes"
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"feed.bz2"
        with patch.object(m["urllib"].request,"build_opener",return_value=Opener(Response(data,duplicate))):
            meta=m["fetch"]("bookworm",path)
        return path.read_bytes()==data and meta["bytes"]==len(data) and meta["sha256"]==hashlib.sha256(data).hexdigest() and meta["Last-Modified"]==HEADERS["Last-Modified"] and meta["Date"]==(None if duplicate else HEADERS["Date"])
check("Stesso download: header, byte e SHA256",fetch_case)
check("Header duplicato non usato",lambda:fetch_case(True))

def future_blocks():
    called=[]
    from datetime import timedelta
    future=(datetime.now(timezone.utc)+timedelta(hours=3)).isoformat()
    D=m["DEF"][:-1]; C=m["COMMON"][:-1]
    xml=f'<oval_definitions xmlns="{D}"><generator><timestamp xmlns="{C}">{future}</timestamp></generator><definitions>'
    for i,cl in enumerate(("patch","inventory"),1):
        xml+=f'<definition id="oval:com.ubuntu.jammy:def:{i}" class="{cl}" version="1"/>'
    xml+='</definitions></oval_definitions>'
    def download(suite,path):
        path.write_bytes(bz2.compress(xml.encode()))
        return HEADERS
    out=io.StringIO()
    with redirect_stdout(out):
        try: m["scan"]("jammy",download,lambda *a:called.append(1))
        except m["OvalError"] as exc:
            return not called and "nel futuro" in str(exc) and "HTTP Date:" in out.getvalue()
    return False
check("Feed futuro blocca evaluator dopo diagnostica",future_blocks)
# Opt-in exception: fixed AuditLab example and adversarial variations.
from datetime import timedelta
from email.utils import format_datetime
META=dict(HEADERS,url=m["feed_url"]("bookworm"),**{
    "Content-Length":"11558744","bytes":11558744,"sha256":"a"*64})
def compat(stamps=FUTURE,meta=META,suite="bookworm",allowed=True,now=NOW,maxage=168):
    out=io.StringIO()
    with redirect_stdout(out):
        try:
            used=m["report_freshness"](stamps,maxage,meta,now,suite,allowed)
            return used,out.getvalue(),""
        except m["OvalError"] as exc:
            return False,out.getvalue(),str(exc)
check("Compat: AuditLab con consenso esplicito",lambda:compat()[0] and "DEBIAN_COMPAT" in compat()[1])
check("Compat: STRICT senza consenso respinge",lambda:bool(compat(allowed=False)[2]))
check("Compat: feed valido rimane STRICT",lambda:compat(FRESH)[0] is False and "STRICT" in compat(FRESH)[1] and not compat(FRESH)[2])
check("Compat: Ubuntu non autorizzato",lambda:bool(compat(suite="jammy")[2]))
check("Compat: Ubuntu Resolute non autorizzato",lambda:bool(compat(suite="resolute")[2]))
check("Compat: derivata non autorizzata",lambda:bool(compat(suite="unknown")[2]))
check("Compat: trixie con URL corretto",lambda:compat(meta=dict(META,url=m["feed_url"]("trixie")),suite="trixie")[0])
check("Compat: URL non pertinente",lambda:bool(compat(meta=dict(META,url="https://example.test/"))[2]))
check("Compat: offset diverso rifiutato",lambda:bool(compat(["2026-12-18T16:25:54-03:00"])[2]))
check("Compat: timestamp futuro UTC rifiutato",lambda:bool(compat(["2026-12-18T19:25:54Z"])[2]))
check("Compat: timestamp scaduto rifiutato",lambda:bool(compat(["2000-01-01T00:00:00-04:00"])[2]))
check("Compat: timestamp senza offset futuro rifiutato",lambda:bool(compat(["2026-12-18T19:25:54"])[2]))
check("Compat: metadati assenti",lambda:bool(compat(meta=None)[2]))
check("Compat: Date assente",lambda:bool(compat(meta=dict(META,Date=None))[2]))
check("Compat: Last-Modified assente",lambda:bool(compat(meta=dict(META,**{"Last-Modified":None}))[2]))
check("Compat: Date fuori tolleranza 5 minuti",lambda:bool(compat(meta=dict(META,Date="Fri, 18 Dec 2026 16:43:35 GMT"))[2]))
check("Compat: pubblicazione dopo Date",lambda:bool(compat(meta=dict(META,**{"Last-Modified":"Fri, 18 Dec 2026 16:50:00 GMT"}))[2]))
check("Compat: pubblicazione antecedente candidato",lambda:bool(compat(meta=dict(META,**{"Last-Modified":"Fri, 18 Dec 2026 15:25:00 GMT"}))[2]))
check("Compat: pubblicazione oltre 10 minuti",lambda:bool(compat(meta=dict(META,**{"Last-Modified":"Fri, 18 Dec 2026 15:36:00 GMT"}))[2]))
check("Compat: dimensione discordante",lambda:bool(compat(meta=dict(META,bytes=1))[2]))
check("Compat: Content-Length duplicato o assente",lambda:bool(compat(meta=dict(META,**{"Content-Length":None}))[2]))
check("Compat: digest mancante",lambda:bool(compat(meta=dict(META,sha256=None))[2]))
check("Compat: eta oltre limite personalizzato",lambda:bool(compat(maxage=1)[2]))
check("Compat: limite eta invalido",lambda:bool(compat(maxage=0)[2]))
check("Compat: timestamp duplicato rifiutato",lambda:bool(compat(FUTURE*2)[2]))
check("Compat: timestamp malformato rifiutato",lambda:bool(compat(["invalid"])[2]))

def pipeline_compat(positive=False, fail=False):
    now=datetime.now(timezone.utc).replace(microsecond=0)
    candidate=now-timedelta(hours=1)
    stamp=candidate.replace(tzinfo=timezone(-timedelta(hours=4))).isoformat()
    C=m["COMMON"][:-1]; D=m["DEF"][:-1]; R=m["RES"][:-1]
    suite="bookworm"
    xml=f'<oval_definitions xmlns="{D}"><generator><timestamp xmlns="{C}">{stamp}</timestamp></generator><definitions>'
    for i,cl in enumerate(("patch","vulnerability"),1):
        xml+=f'<definition id="oval:org.debian:def:{i}" class="{cl}" version="1"><metadata><affected family="unix"><platform>Debian GNU/Linux 12</platform></affected></metadata></definition>'
    xml+='</definitions></oval_definitions>'
    data=bz2.compress(xml.encode())
    report=f'<oval_results xmlns="{R}"><results><system><definitions><definition definition_id="oval:org.debian:def:1" version="1" result="false"/><definition definition_id="oval:org.debian:def:2" version="1" result="{"unknown" if fail else "true" if positive else "false"}"/></definitions></system></results></oval_results>'
    def download(suite,path):
        path.write_bytes(data)
        return {"Date":format_datetime(now,usegmt=True),"Last-Modified":format_datetime(candidate+timedelta(seconds=30),usegmt=True),
                "Content-Length":str(len(data)),"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),"url":m["feed_url"](suite)}
    def evaluate(defs,out,diag):
        out.write_text(report)
    with redirect_stdout(io.StringIO()):
        rc=m["scan"](suite,download,evaluate,allow_debian_time_compat=True)
    return rc==(2 if fail else 12 if positive else 11)
check("Compat pipeline senza CVE: codice 11",pipeline_compat)
check("Compat pipeline con CVE: codice 12",lambda:pipeline_compat(True))
check("Compat pipeline incompleta: errore 2",lambda:pipeline_compat(fail=True))
print("="*60)
print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed+failed}")
print("="*60)
sys.exit(bool(failed))
