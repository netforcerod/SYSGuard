#!/usr/bin/python3
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
H=runpy.run_path(str(LIB/"sysguard-report-online.py"))

def event(module,started="1",reason="Esito verificato",native="",helper="0",override="",ok=1,warn=0,err=0,skip=0,feed=0,metrics=()):
    return b"\0".join(str(v).encode() for v in (module,started,reason,native,helper,override,ok,warn,err,skip,feed,len(metrics),*metrics))+b"\0"
def build(data,counts,mode="vulnerabilities-all",backend="debsecan"):
    return H["build"](data,("2026-12-20T15:00:00Z",1000),"2.4-dev","/var/log/sysguard-v2.log",mode,backend,
        dict(zip(H["M"]["COUNTERS"],counts)),ended=("2026-12-20T15:00:01Z",1000001000),host="AuditLab",os_info={"ID":"debian"},arch="x86_64",run_id="test")

DB=event("debsecan",native="0",helper="10",ok=0,warn=1,metrics=("raw_findings",10,"unique_cves",10,"report",9,"review",1,"ignore",0))
OV=event("oval",helper="11",feed=1,metrics=("feed_definitions",69058,"positive_definitions",0))
COR=event("cve_correlation",helper="10",override="OK",ok=0,metrics=("unique_debsecan",10,"unique_oval",0,"common",0,"only_debsecan",10,"only_oval",0,"union",10))

class OnlineTests(unittest.TestCase):
    def test_both_with_reserve(self):
        s=build(DB+OV+COR,(1,1,0,0,1))
        self.assertEqual((s["summary"]["exit_code"],s["summary"]["scanner_started"]),(10,2))
        self.assertEqual(s["records"][-1]["status"],"OK")
    def test_ubuntu(self):
        s=build(event("oval",helper="10",ok=0,warn=1),(0,1,0,0,0),backend="oval")
        self.assertEqual(s["records"][3]["status"],"NOT_APPLICABLE")
        self.assertEqual(s["records"][5]["status"],"NOT_APPLICABLE")
    def test_strict_error(self):
        ov=event("oval",helper="2",ok=0,err=1)
        cor=event("cve_correlation",started="0",helper="",override="NOT_RUN",ok=0)
        s=build(DB+ov+cor,(0,1,1,0,0))
        self.assertEqual(s["summary"]["exit_code"],1)
        self.assertEqual(s["records"][-1]["status"],"NOT_RUN")
    def test_correlation_error(self):
        s=build(DB+OV+event("cve_correlation",helper="2",ok=0,err=1),(1,1,1,0,1))
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_debsecan_only(self):
        self.assertEqual(build(DB,(0,1,0,0,0),mode="debsecan")["records"][4]["status"],"NOT_REQUESTED")
    def test_auto_fallback(self):
        s=build(OV,(1,0,0,0,1),mode="vulnerabilities")
        self.assertEqual(s["records"][3]["status"],"NOT_REQUESTED")
    def test_debsecan_inapplicable(self):
        s=build(b"",(0,0,1,0,0),mode="debsecan",backend="oval")
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_backend_failure(self):
        s=build(b"",(0,0,1,0,0),mode="vulnerabilities",backend="")
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_oval_reserve_positive(self):
        s=build(event("oval",helper="12",ok=0,warn=1,feed=1),(0,1,0,0,1),mode="oval")
        self.assertEqual(s["records"][4]["assurance"],"reserve")
    def test_counter_disagreement(self):
        with self.assertRaises(H["ContractError"]): build(DB+OV+COR,(2,1,0,0,1))
    def test_missing_correlation(self):
        with self.assertRaises(H["ContractError"]): build(DB+OV,(1,1,0,0,1))
    def test_out_of_scope(self):
        with self.assertRaises(H["ContractError"]): build(DB+OV,(1,1,0,0,1),mode="oval")
    def test_metrics_debsecan(self):
        values=H["metrics"]("debsecan",["Segnalazioni complessive: 10","CVE univoche: 5","  REPORT: 7","  REVIEW: 2","  IGNORE: 1"])
        self.assertEqual(values["unique_cves"],5)
    def test_metrics_oval_debian(self):
        values=H["metrics"]("oval",["Definizioni feed: 20","Definizioni patch: 5","  true: 1","  false: 4","Definizioni vulnerability: 15","  true: 2"])
        self.assertEqual(values["positive_definitions"],3)
    def test_metrics_oval_ubuntu(self):
        values=H["metrics"]("oval",["Definizioni feed: 20","Definizioni patch: 19","  true: 4"])
        self.assertEqual(values["positive_definitions"],4)
    def test_metrics_correlation(self):
        values=H["metrics"]("cve_correlation",["CVE univoche debsecan: 10","CVE univoche OVAL: 2","CVE comuni: 1","CVE solo debsecan: 9","CVE solo OVAL: 1","CVE univoche complessive: 11"])
        self.assertEqual(values["union"],11)
    def test_metrics_duplicate(self):
        with self.assertRaises(H["ContractError"]): H["metrics"]("oval",["Definizioni feed: 2","Definizioni feed: 3"])
    def test_oval_positive_disagreement(self):
        with self.assertRaises(H["ContractError"]):
            build(event("oval",helper="0",metrics=("feed_definitions",10,"positive_definitions",1)),(1,0,0,0,0),mode="oval")
    def test_debsecan_action_disagreement(self):
        with self.assertRaises(H["ContractError"]):
            build(event("debsecan",helper="0",metrics=("report",1,"review",0)),(1,0,0,0,0),mode="debsecan")
    def test_metrics_missing(self):
        with self.assertRaises(H["ContractError"]): H["metrics"]("oval",["Definizioni feed: 2","Definizioni patch: 1"])

class WrapperTest(unittest.TestCase):
    def test_dispatch_and_report(self):
        source=(ROOT/"usr/local/bin/sysguard-v2").read_text()
        names=("result_ok","result_warning","result_error","result_skipped","module_dispatch","module_unavailable","vulnerability_dispatch","correlate_checks","report_online_capture","report_online_metrics","online_report_audit")
        funcs="\n".join(re.search(r"^"+n+r"\(\) \{\n.*?^\}",source,re.M|re.S).group() for n in names)
        shell=r"""
set -uo pipefail
CONTROLS_OK=0 WARNINGS=0 ERRORS=0 SKIPPED=0 FEED_WARNINGS=0
COLOR_STDOUT=0 COLOR_ORANGE=93 VERSION=2.4-dev ALLOW_DEBIAN_TIME_COMPAT=1
LOG_FILE="$PWD/audit.log" DEBSECAN=/bin/true OSCAP=/bin/true
info() { printf '%s\n' "$*"; }
ok() { :; }; warn() { :; }; error() { :; }; log() { :; }
new_temp() { REPLY="$(mktemp "$PWD/event.XXXXXX")"; }
python_helper() { local helper="$1"; shift; if [[ "$helper" == sysguard-correlate.py ]]; then fake_correlation; else /usr/bin/python3 -I "$LIB/$helper" "$@"; fi; }
resolve_vulnerability_backend() { REPLY=debsecan; }
debsecan_check() {
  REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_HELPER=10
  REPORT_METRICS=(raw_findings 10 unique_cves 10 report 9 review 1 ignore 0)
  DB_RAW=raw DB_REPORT=report DB_STATUS=10
  result_warning "debsecan warning"
}
oval_check() {
  REPORT_STARTED=1; REPORT_HELPER=11; REPORT_REASON="OVAL con riserva"
  REPORT_METRICS=(feed_definitions 69058 positive_definitions 0)
  ((CONTROLS_OK+=1)); ((FEED_WARNINGS+=1))
  OVAL_DETAILS=details OVAL_REPORT=report OVAL_STATUS=11
}
detail_begin() { return 0; }
detail_record() { return 0; }
fake_correlation() {
  printf 'CVE univoche debsecan: 10\nCVE univoche OVAL: 0\nCVE comuni: 0\nCVE solo debsecan: 10\nCVE solo OVAL: 0\nCVE univoche complessive: 10\n'
  return 10
}
summary() { printf 'RIEPILOGO STORICO\n' | tee -a "$LOG_FILE"; }
logging_fatal() { exit 1; }
"""
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run(["/bin/bash","--noprofile","--norc"],input=shell+funcs+"\nonline_report_audit vulnerabilities-all required all\n",cwd=d,env=dict(os.environ,LIB=str(LIB)),capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn("RIEPILOGO AUDIT SYSGuard",p.stdout)
            self.assertIn("Attendibilita temporale feed: DEBIAN_COMPAT",p.stdout)
            self.assertIn("CVE complessive: 10",p.stdout)
            self.assertNotIn("RIEPILOGO STORICO",p.stdout)
            self.assertIn("RIEPILOGO STORICO",(Path(d)/"audit.log").read_text())

if __name__=="__main__":
    unittest.main(verbosity=2)
