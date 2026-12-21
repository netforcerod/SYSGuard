#!/usr/bin/python3
"""Suite OVAL deterministica offline (nessun feed o scanner reale)."""
import bz2
from contextlib import redirect_stdout
import io
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import runpy
import tempfile
import sys
import subprocess
from unittest.mock import patch
from xml.parsers.expat import ExpatError

m = runpy.run_path(str(Path(__file__).with_name("sysguard-oval.py")))
P = "oval:com.ubuntu.jammy:def:11"
Q = "oval:com.ubuntu.jammy:def:12"
I = "oval:com.ubuntu.jammy:def:1"
D = m["DEF"][:-1]
R = m["RES"][:-1]
EXPECTED = {P: ("1","patch"), Q: ("2","patch"), I: ("1","inventory")}
passed = failed = 0


def generator(timestamp=None):
    value = timestamp or datetime.now(timezone.utc).isoformat()
    return '<generator><timestamp xmlns="'+m["COMMON"][:-1]+'">'+value+'</timestamp></generator>'


def source(items=EXPECTED):
    return '<oval_definitions xmlns="'+D+'">'+generator()+'<definitions>'+''.join(
        f'<definition id="{k}" version="{v}" class="{c}"/>' for k,(v,c) in items.items()
    )+'</definitions></oval_definitions>'


def report(rows=None):
    if rows is None:
        rows = [(P,"1","false"),(Q,"2","false"),(I,"1","true")]
    return '<oval_results xmlns="'+R+'"><results><system><definitions>'+''.join(
        f'<definition definition_id="{k}" version="{v}" result="{r}"/>' for k,v,r in rows
    )+'</definitions></system></results></oval_results>'


def parse_def(text, suite="jammy"):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/"defs.xml"
        path.write_text(text)
        return m["definitions"](path,suite)


def parse_result(text):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"results.xml"
        path.write_text(text)
        return m["results"](path,EXPECTED)


def reject(call):
    try:
        call()
    except (m["OvalError"], OSError, EOFError, ExpatError):
        return True
    return False


def check(name, test):
    global passed, failed
    try:
        ok=bool(test())
    except Exception as exc:
        ok=False
        print("  Diagnostica:", repr(exc))
    print("[PASS]" if ok else "[FAIL]",name)
    passed += ok
    failed += not ok


def outcome(patch, inventory):
    with redirect_stdout(io.StringIO()):
        return m["summarize"](patch,inventory)


def pipeline(xml, result_xml, failure=False, suite="jammy"):
    created=[]
    def download(suite, path):
        created.append(path.parent)
        path.write_bytes(bz2.compress(xml.encode()))
    def evaluate(defs, out, diagnostic):
        assert defs.is_file()
        if failure:
            raise m["OvalError"]("errore scanner simulato")
        out.write_text(result_xml)
    try:
        with redirect_stdout(io.StringIO()):
            return m["scan"](suite,download,evaluate)
    finally:
        assert all(not d.exists() for d in created), "Directory temporanea non pulita"


def invalid_compression(payload,limit=1024):
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        (root/"in").write_bytes(payload)
        return reject(lambda:m["decompress"](root/"in",root/"out",limit))


def cli_guard():
    with patch.object(m["runpy"],"run_path",return_value={
        "profile":lambda _:("UNVERIFIED",None),"read_release":lambda:{"ID":"debian"}}):
        return reject(m["local_suite"])


def scanner_failure():
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        with patch.object(m["subprocess"],"run",return_value=subprocess.CompletedProcess([],1)):
            with redirect_stdout(io.StringIO()):
                return reject(lambda:m["evaluate"](root/"defs",root/"results",root/"diag"))


print("="*60)
print("SYSGUARD - NON REGRESSIONE BACKEND OVAL")
print("="*60)
check("URL Jammy ufficiale",lambda:m["feed_url"]("jammy")=="https://security-metadata.canonical.com/oval/com.ubuntu.jammy.usn.oval.xml.bz2")
check("URL Noble ufficiale",lambda:m["feed_url"]("noble").endswith("com.ubuntu.noble.usn.oval.xml.bz2"))
check("URL Resolute ufficiale",lambda:m["feed_url"]("resolute")=="https://security-metadata.canonical.com/oval/com.ubuntu.resolute.usn.oval.xml.bz2")
check("URL Ubuntu 26.10 non ammesso",lambda:reject(lambda:m["feed_url"]("stonking")))
check("URL Debian Bookworm ufficiale",lambda:m["feed_url"]("bookworm")=="https://www.debian.org/security/oval/oval-definitions-bookworm.xml.bz2")
check("Path traversal rifiutato",lambda:reject(lambda:m["feed_url"]("../jammy")))
check("Redirect rifiutato",lambda:reject(lambda:m["NoRedirect"]().redirect_request(None,None,302,"",{},"http://example.test")))
check("Definizioni valide",lambda:parse_def(source())==EXPECTED)
check("Noble valido",lambda:len(parse_def(source().replace("jammy","noble"),"noble"))==3)
check("Resolute valido",lambda:len(parse_def(source().replace("jammy","resolute"),"resolute"))==3)
check("Resolute rifiuta feed Noble",lambda:reject(lambda:parse_def(source().replace("jammy","noble"),"resolute")))
check("Noble rifiuta feed Resolute",lambda:reject(lambda:parse_def(source().replace("jammy","resolute"),"noble")))
check("Feed altra suite rifiutato",lambda:reject(lambda:parse_def(source(),"noble")))
check("Namespace fonte errato",lambda:reject(lambda:parse_def(source().replace(D,"urn:fake"))))
check("XML fonte troncato",lambda:reject(lambda:parse_def(source()[:-3])))
check("Duplicato fonte",lambda:reject(lambda:parse_def(source().replace("</definitions>",f'<definition id="{P}" version="1" class="patch"/></definitions>'))))
check("Fonte priva di patch",lambda:reject(lambda:parse_def(source({I:EXPECTED[I]}))))
check("Fonte priva di inventario",lambda:reject(lambda:parse_def(source({P:EXPECTED[P]}))))
check("Classe estranea",lambda:reject(lambda:parse_def(source().replace('class="patch"','class="vulnerability"'))))
check("Versione fonte non numerica",lambda:reject(lambda:parse_def(source().replace('version="2"','version="abc"'))))
check("DTD fonte rifiutato",lambda:reject(lambda:parse_def('<!DOCTYPE oval_definitions [<!ENTITY x "x">]>'+source())))
check("Report valido",lambda:parse_result(report())==({P:"false",Q:"false"},{I:"true"}))
check("Report troncato",lambda:reject(lambda:parse_result(report()[:-3])))
check("Report namespace errato",lambda:reject(lambda:parse_result(report().replace(R,"urn:fake"))))
check("Report risultato mancante",lambda:reject(lambda:parse_result(report([(P,"1","false"),(I,"1","true")]))))
check("Report duplicato",lambda:reject(lambda:parse_result(report([(P,"1","false"),(P,"1","true"),(Q,"2","false"),(I,"1","true")]))))
check("Report risultato estraneo",lambda:reject(lambda:parse_result(report([(P,"1","false"),(Q,"2","false"),(I,"1","true"),("extra","1","false")]))))
check("Report versione incoerente",lambda:reject(lambda:parse_result(report().replace('version="2"','version="3"'))))
check("Report stato sconosciuto",lambda:reject(lambda:parse_result(report().replace('result="false"','result="oops"'))))
check("Report piu sistemi",lambda:reject(lambda:parse_result(report().replace("</results>", "<system/></results>"))))
check("Report DTD rifiutato",lambda:reject(lambda:parse_result('<!DOCTYPE oval_results>'+report())))
check("Zero patch mancanti",lambda:outcome({P:"false",Q:"false"},{I:"true"})==0)
check("Patch mancante",lambda:outcome({P:"true",Q:"false"},{I:"true"})==10)
check("Patch non applicabile con altro risultato valido",lambda:outcome({P:"not applicable",Q:"false"},{I:"true"})==0)
for state in ("unknown","error","not evaluated"):
    check("Incompleto: "+state,lambda state=state:outcome({P:state,Q:"true"},{I:"true"})==2)
check("Tutte patch non applicabili: nessun falso OK",lambda:outcome({P:"not applicable",Q:"not applicable"},{I:"true"})==2)
check("Inventario falso",lambda:outcome({P:"false"},{I:"false"})==2)
check("Inventario sconosciuto",lambda:outcome({P:"false"},{I:"unknown"})==2)
check("Inventario mancante",lambda:outcome({P:"false"},{})==2)
check("Archivio non BZIP2",lambda:invalid_compression(b"bad"))
check("Archivio vuoto",lambda:invalid_compression(bz2.compress(b"")))
check("Limite decompressione",lambda:invalid_compression(bz2.compress(b"x"*100),10))
check("Pipeline simulata pulita e cleanup",lambda:pipeline(source(),report())==0)
check("Pipeline simulata patch mancante e cleanup",lambda:pipeline(source(),report().replace('result="false"','result="true"',1))==10)
check("Resolute pipeline STRICT senza positivi e cleanup",lambda:pipeline(source().replace("jammy","resolute"),report().replace("jammy","resolute"),suite="resolute")==0)
check("Resolute pipeline STRICT con positivi e cleanup",lambda:pipeline(source().replace("jammy","resolute"),report().replace("jammy","resolute").replace('result="false"','result="true"',1),suite="resolute")==10)
check("Resolute pipeline rifiuta risultati altra suite",lambda:reject(lambda:pipeline(source().replace("jammy","resolute"),report(),suite="resolute")))
check("Resolute compat Debian bloccata prima del download",lambda:reject(lambda:m["scan"]("resolute",downloader=lambda *a: (_ for _ in ()).throw(AssertionError("download non ammesso")),allow_debian_time_compat=True)))
check("Pipeline simulata errore scanner e cleanup",lambda:reject(lambda:pipeline(source(),report(),True)))
check("Pipeline simulata report incompleto e cleanup",lambda:reject(lambda:pipeline(source(),report()[:-3])))
check("Blocco piattaforma non verificata",cli_guard)
check("Codice errore OpenSCAP",scanner_failure)
DP="oval:org.debian:def:100"
DV="oval:org.debian:def:200"
DE={DP:("1","patch"),DV:("1","vulnerability")}

def debian_source(platform="Debian GNU/Linux 12"):
    return '<oval_definitions xmlns="'+D+'">'+generator()+'<definitions>'+''.join(
        f'<definition id="{k}" version="{v}" class="{c}"><metadata><affected family="unix"><platform>{platform}</platform></affected><reference source="CVE" ref_id="CVE-2026-12345"/></metadata></definition>'
        for k,(v,c) in DE.items())+'</definitions></oval_definitions>'

def debian_outcome(patch="false", vuln="false"):
    with redirect_stdout(io.StringIO()):
        return m["summarize_debian"]({DP:patch,DV:vuln},DE,{})

def debian_results(text):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"result.xml"; path.write_text(text)
        return m["result_states"](path,DE)

def debian_refs():
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"feed.xml"; path.write_text(debian_source())
        refs={}
        return m["definitions"](path,"bookworm",refs)==DE and refs[DP]=={"CVE-2026-12345"}

check("URL Debian Trixie ufficiale",lambda:m["feed_url"]("trixie").endswith("oval-definitions-trixie.xml.bz2"))
check("Debian feed patch e vulnerability",lambda:parse_def(debian_source(),"bookworm")==DE)
check("Trixie feed valido",lambda:parse_def(debian_source("Debian GNU/Linux 13"),"trixie")==DE)
check("Debian piattaforma errata",lambda:reject(lambda:parse_def(debian_source("Debian GNU/Linux 13"),"bookworm")))
check("Debian piattaforma assente",lambda:reject(lambda:parse_def(debian_source().replace("<platform>Debian GNU/Linux 12</platform>",""),"bookworm")))
check("Debian ID non pertinente",lambda:reject(lambda:parse_def(debian_source().replace("oval:org.debian","oval:com.ubuntu"),"bookworm")))
check("Debian inventario estraneo",lambda:reject(lambda:parse_def(debian_source().replace('class="patch"','class="inventory"'),"bookworm")))
check("Debian riferimenti CVE",debian_refs)
check("Debian report valido",lambda:debian_results(report([(DP,"1","false"),(DV,"1","true")]))=={DP:"false",DV:"true"})
check("Debian report incompleto",lambda:reject(lambda:debian_results(report([(DP,"1","false")]))))
check("Debian esito pulito",lambda:debian_outcome()==0)
check("Debian patch mancante",lambda:debian_outcome("true")==10)
check("Debian vulnerabilita rilevata",lambda:debian_outcome("false","true")==10)
check("Debian errore prevale su vulnerabilita",lambda:debian_outcome("error","true")==2)
check("Debian not evaluated",lambda:debian_outcome("false","not evaluated")==2)
check("Debian classe tutta non applicabile",lambda:debian_outcome("not applicable","false")==2)
def debian_pipeline():
    def download(suite,path):
        path.write_bytes(bz2.compress(debian_source().encode()))
    def evaluate(defs,out,diagnostic):
        out.write_text(report([(DP,"1","false"),(DV,"1","true")]))
    with redirect_stdout(io.StringIO()):
        return m["scan"]("bookworm",download,evaluate)==10
check("Pipeline Debian simulata",debian_pipeline)
def bookworm_local():
    with patch.object(m["runpy"],"run_path",return_value={
        "profile":lambda _:("TARGET","debsecan"),
        "read_release":lambda:{"ID":"debian","VERSION_CODENAME":"bookworm"}}):
        return m["local_suite"]()=="bookworm"
check("Piattaforma Bookworm autorizzata",bookworm_local)
MODERN_HELP = b"Options:\n   --definitions   - Validate OVAL Definitions\n   --skip-schematron  - Skip schematron\n"
LEGACY_HELP = b"Options:\n   --definitions   - Validate OVAL Definitions\n   --schematron  - Use schematron in addition to XML Schema\n"


def validate_pipeline(help_text=MODERN_HELP, validate_rc=0, help_rc=0):
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        with patch.object(m["subprocess"],"run",side_effect=[
            subprocess.CompletedProcess([],help_rc,help_text),
            subprocess.CompletedProcess([],validate_rc,b"invalid XML" if validate_rc else b""),
            subprocess.CompletedProcess([],0,b"")]) as mocked:
            with redirect_stdout(io.StringIO()):
                failed = reject(lambda: m["evaluate"](root/"defs",root/"results",root/"diag"))
            return failed, mocked.call_args_list


def valid_commands(help_text, modern):
    failed, calls = validate_pipeline(help_text)
    return (not failed and len(calls)==3 and calls[0].args[0][-1]=="--help"
            and "--definitions" in calls[1].args[0]
            and ("--skip-schematron" in calls[1].args[0])==modern
            and "--schematron" not in calls[1].args[0]
            and "--without-syschar" in calls[2].args[0]
            and all(flag not in calls[2].args[0] for flag in ("--skip-validation","--skip-valid"))
            and calls[1].kwargs["timeout"]==300)

check("Validazione XSD e scansione senza bypass",lambda:valid_commands(MODERN_HELP,True))
check("OpenSCAP 1.2: XSD con Schematron opt-in disattivata",lambda:valid_commands(LEGACY_HELP,False))
for label, help_text in (("moderna",MODERN_HELP),("legacy",LEGACY_HELP)):
    check("XSD rifiutata, nessun retry o scan: "+label,
          lambda h=help_text: (lambda x:x[0] and len(x[1])==2)(validate_pipeline(h,validate_rc=2)))
check("Help non disponibile: nessuna validazione o scan",lambda:(lambda x:x[0] and len(x[1])==1)(validate_pipeline(help_rc=1)))
check("Help senza opzione definitions: fail closed",lambda:(lambda x:x[0] and len(x[1])==1)(validate_pipeline(b" --schematron\n")))
check("Help senza modalita riconosciuta: fail closed",lambda:(lambda x:x[0] and len(x[1])==1)(validate_pipeline(b" --definitions\n")))
# Freshness e dettagli JSONL.
now=datetime(2026,12,18,12,tzinfo=timezone.utc)
def fresh(values, age=168):
    return m["validate_freshness"](values,age,now)
check("Timestamp UTC valido",lambda:fresh(["2026-12-18T12:00:00Z"])[1]==timedelta(0))
check("Fuso orario convertito",lambda:fresh(["2026-12-18T08:00:00-04:00"])[1]==timedelta(0))
check("Timestamp senza fuso documentato",lambda:fresh(["2026-12-18T12:00:00"])[2] is True)
check("Timestamp mancante",lambda:reject(lambda:fresh([])))
check("Timestamp duplicato",lambda:reject(lambda:fresh(["2026-12-18T12:00:00Z"]*2)))
check("Data impossibile",lambda:reject(lambda:fresh(["2026-02-30T12:00:00Z"])))
check("Timestamp malformato",lambda:reject(lambda:fresh(["2026-12-18"])))
check("Feed scaduto",lambda:reject(lambda:fresh(["2026-12-01T00:00:00Z"])))
check("Feed oltre limite configurato",lambda:reject(lambda:fresh(["2026-12-18T10:00:00Z"],1)))
check("Feed futuro oltre tolleranza",lambda:reject(lambda:fresh(["2026-12-18T15:00:00Z"])))
check("Feed al limite tolleranza",lambda:fresh(["2026-12-18T14:00:00Z"])[1]==-timedelta(hours=2))
check("Feed al limite eta",lambda:fresh(["2026-12-11T12:00:00Z"])[1]==timedelta(hours=168))
def stale_blocks_scanner():
    called=[]
    def download(suite,path):
        xml=source()
        import re
        xml=re.sub(r"<timestamp[^>]*>[^<]+</timestamp>","<timestamp xmlns='"+m["COMMON"][:-1]+"'>2000-01-01T00:00:00Z</timestamp>",xml)
        path.write_bytes(bz2.compress(xml.encode()))
    with redirect_stdout(io.StringIO()):
        result=reject(lambda:m["scan"]("jammy",download,lambda *a:called.append(1)))
    return result and not called
check("Feed scaduto blocca scanner",stale_blocks_scanner)
def all_details():
    group={f"oval:org.debian:def:{i}":"true" for i in range(125)}
    stream=io.StringIO()
    stdout=io.StringIO()
    with redirect_stdout(stdout):
        m["emit_details"](group,"vulnerability",{},stream)
    rows=[json.loads(line) for line in stream.getvalue().splitlines()]
    return len(rows)==125 and len({r["definition_id"] for r in rows})==125 and "oval:org.debian:def:" not in stdout.getvalue()
check("125 dettagli JSONL senza troncamento o duplicazione terminale",all_details)
def detail_states():
    stream=io.StringIO()
    with redirect_stdout(io.StringIO()):
        m["emit_details"]({"a":"true","b":"false","c":"unknown","d":"not applicable","e":"error","f":"not evaluated"},"patch",{"a":{"CVE-2026-1234"}},stream)
    rows=[json.loads(x) for x in stream.getvalue().splitlines()]
    return {r["state"] for r in rows}=={"true","unknown","error","not evaluated"} and rows[0]["references"]==["CVE-2026-1234"]
check("Dettagli esiti rilevanti e riferimenti",detail_states)
def secure_detail(kind):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"file"
        path.touch(mode=0o600)
        path.chmod(0o600)
        if kind=="valid":
            with m["open_details"](path) as dest: dest.write("ok")
            return path.read_text()=="ok"
        if kind=="mode": path.chmod(0o644)
        if kind=="nonempty": path.write_text("data")
        if kind=="symlink":
            target=Path(d)/"target"; path.rename(target); path.symlink_to(target)
        if kind=="hardlink": os.link(path,Path(d)/"other")
        if kind=="fifo": path.unlink(); os.mkfifo(path,0o600)
        return reject(lambda:m["open_details"](path))
for kind in ("valid","mode","nonempty","symlink","hardlink","fifo"):
    check("File dettagli "+kind,lambda kind=kind:secure_detail(kind))
print("="*60)
print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed+failed}")
print("="*60)
sys.exit(bool(failed))
