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
H=runpy.run_path(str(LIB/"sysguard-report-offline.py"))

def event(module,started="1",reason="Esito verificato",native="0",helper="",extra="0",ok="1",warn="0",err="0",skip="0",metrics=()):
    return b"\0".join(str(v).encode() for v in (module,"nativa",started,reason,native,helper,extra,ok,warn,err,skip,len(metrics),*metrics))+b"\0"

def base(a=None,r=None,l=None):
    return (a if a is not None else event("aide",extra="1",ok="2")) + (r if r is not None else event("rkhunter")) + (l if l is not None else event("lynis"))

def build(raw,counts):
    return H["build"](raw,("2026-12-20T15:00:00Z",1_000_000),"2.4-dev","/var/log/sysguard-v2.log",
        dict(zip(H["M"]["COUNTERS"],counts)),ended=("2026-12-20T15:00:01Z",1_001_000_000),host="AuditLab",os_info={"ID":"debian"},arch="x86_64",run_id="test")

class CollectorTests(unittest.TestCase):
    def test_legacy_config_count(self):
        s=build(base(),(4,0,0,0,0))
        self.assertEqual(s["summary"]["scanner_started"],3)
        self.assertEqual(s["summary"]["counters"]["controls_ok"],4)
    def test_legacy_warning(self):
        s=build(base(a=event("aide",extra="1",ok="1",warn="1",native="5")),(3,1,0,0,0))
        self.assertEqual(s["records"][0]["status"],"WARNING")
    def test_legacy_error(self):
        s=build(base(a=event("aide",started="0",extra="1",ok="1",err="1",native="")),(3,0,1,0,0))
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_multiprofile(self):
        s=build(base(a=event("aide",helper="10",native="",ok="0",warn="1")),(2,1,0,0,0))
        self.assertEqual(s["records"][0]["helper_exit"],10)
    def test_skip(self):
        s=build(base(r=event("rkhunter",started="0",native="",ok="0",skip="1")),(3,0,0,1,0))
        self.assertEqual(s["summary"]["status"],"PARTIAL")
    def test_no_coverage(self):
        rows=b"".join(event(m,started="0",native="",ok="0",skip="1") for m in ("aide","rkhunter","lynis"))
        self.assertEqual(build(rows,(0,0,1,3,0))["summary"]["exit_code"],1)
    def test_lynis_metrics(self):
        s=build(base(l=event("lynis",metrics=("hardening_index","96","warnings","0","suggestions","2"))),(4,0,0,0,0))
        self.assertEqual(s["records"][2]["metrics"]["hardening_index"],96)
    def test_lynis_invalid_report(self):
        s=build(base(l=event("lynis",ok="0",warn="1")),(3,1,0,0,0))
        self.assertEqual(s["records"][2]["assurance"],"not_assessed")
    def test_inconsistent(self):
        with self.assertRaises(H["ContractError"]): build(base(),(3,0,0,0,0))
    def test_missing_event(self):
        with self.assertRaises(H["ContractError"]): H["decode"](event("aide"))
    def test_extra_event(self):
        with self.assertRaises(H["ContractError"]): H["decode"](base()+event("aide"))
    def test_truncated(self):
        with self.assertRaises(H["ContractError"]): H["decode"](base()[:-1])
    def test_non_numeric(self):
        with self.assertRaises(H["ContractError"]): H["decode"](base(a=event("aide",ok="x")))
    def test_duplicate_metric(self):
        with self.assertRaises(H["ContractError"]): H["decode"](base(r=event("rkhunter",metrics=("warning_messages","0","warning_messages","0"))))

class WrapperTests(unittest.TestCase):
    def run_wrapper(self,scenario):
        source=(ROOT/"usr/local/bin/sysguard-v2").read_text()
        names=("result_ok","result_warning","result_error","result_skipped","report_offline_module","offline_check","check_audit_coverage")
        functions="\n".join(re.search(r"^"+n+r"\(\) \{\n.*?^\}",source,re.M|re.S).group() for n in names)
        shell=r"""
set -uo pipefail
CONTROLS_OK=0 WARNINGS=0 ERRORS=0 SKIPPED=0 FEED_WARNINGS=0
COLOR_STDOUT=0 COLOR_ORANGE=93 VERSION=2.4-dev
AIDE_CONF=/etc/aide/test.conf
LOG_FILE="$PWD/audit.log"
info() { printf '%s\n' "$*"; }
ok() { :; }; warn() { :; }; error() { :; }; log() { :; }
new_temp() { REPLY="$(mktemp "$PWD/event.XXXXXX")"; }
python_helper() {
    local helper="$1"; shift
    if [[ "$SCENARIO" == fallback && "$1" == render ]]; then return 2; fi
    /usr/bin/python3 -I "$LIB/$helper" "$@"
}
module_dispatch() {
    local name="$2"
    if [[ "$SCENARIO" == missing ]]; then result_skipped "$name assente"; return; fi
    case "$name" in
      AIDE) REPORT_CONFIG_OK=1; result_ok config; REPORT_STARTED=1; REPORT_NATIVE=5; result_warning "AIDE: differenze" ;;
      rkhunter) REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_METRICS=(warning_messages 0); result_ok "rkhunter: OK" ;;
      Lynis) REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_METRICS=(hardening_index 96 warnings 0); result_ok "Lynis: OK" ;;
    esac
}
summary() { printf 'RIEPILOGO STORICO\n' | tee -a "$LOG_FILE"; }
logging_fatal() { exit 1; }
"""
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run(["/bin/bash","--noprofile","--norc"],input=shell+functions+"\noffline_check\nprintf 'COUNTERS:%s:%s:%s:%s\\n' \"$CONTROLS_OK\" \"$WARNINGS\" \"$ERRORS\" \"$SKIPPED\"\n",cwd=d,env=dict(os.environ,LIB=str(LIB),SCENARIO=scenario),capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn("RIEPILOGO STORICO",(Path(d)/"audit.log").read_text())
            return p.stdout
    def test_wrapper(self):
        x=self.run_wrapper("normal")
        self.assertIn("RIEPILOGO AUDIT SYSGuard",x)
        self.assertNotIn("RIEPILOGO STORICO",x)
        self.assertIn("COUNTERS:3:1:0:0",x)
        self.assertIn("Hardening index: 96/100",x)
    def test_wrapper_fallback(self):
        x=self.run_wrapper("fallback")
        self.assertIn("RIEPILOGO STORICO",x)
        self.assertIn("COUNTERS:3:1:0:0",x)
    def test_wrapper_missing(self):
        x=self.run_wrapper("missing")
        self.assertIn("COUNTERS:0:0:1:3",x)
        self.assertIn("Codice uscita audit: 1",x)

if __name__=="__main__":
    unittest.main(verbosity=2)
