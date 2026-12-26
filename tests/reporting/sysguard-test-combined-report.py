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
H=runpy.run_path(str(LIB/"sysguard-report-combined.py"))
T=runpy.run_path(str(ROOT/"tests/reporting/sysguard-test-offline-report.py"))
V=runpy.run_path(str(ROOT/"tests/reporting/sysguard-test-online-report.py"))
local_event=T["event"]; online_event=V["event"]; base=T["base"]
DB=V["DB"]; OV=V["OV"]

def build(local,online,counts,mode="check",backend="debsecan"):
    return H["build"](local,online,("2026-12-20T15:00:00Z",1000),"2.4-dev","/var/log/sysguard-v2.log",mode,backend,
        dict(zip(H["M"]["COUNTERS"],counts)),ended=("2026-12-20T15:00:01Z",1000001000),host="AuditLab",os_info={"ID":"debian"},arch="x86_64",run_id="test")

class ModelTests(unittest.TestCase):
    def invalid(self,*args,**kw):
        with self.assertRaises(H["M"]["ContractError"]): build(*args,**kw)
    def test_full_debian(self):
        s=build(base(),DB,(4,1,0,0,0))
        self.assertEqual((s["summary"]["scanner_started"],s["summary"]["exit_code"]),(4,10))
        self.assertEqual(s["records"][-1]["status"],"NOT_REQUESTED")
    def test_full_ubuntu(self):
        s=build(base(),online_event("oval",helper="0"),(5,0,0,0,0),backend="oval")
        self.assertEqual(s["records"][3]["status"],"NOT_APPLICABLE")
    def test_full_fallback(self):
        s=build(base(),OV,(5,0,0,0,1))
        self.assertEqual((s["records"][3]["status"],s["summary"]["status"]),("NOT_REQUESTED","RESERVE"))
    def test_full_missing_optional(self):
        s=build(base(),online_event("oval",started="0",helper="",ok=0,skip=1),(4,0,0,1,0),backend="oval")
        self.assertEqual(s["summary"]["status"],"PARTIAL")
    def test_no_backend(self):
        s=build(base(),b"",(4,0,0,1,0),backend="none")
        self.assertEqual(s["global_skipped"],1)
        self.assertIn("Controllo vulnerabilita saltato",H["R"]["plain"](s))
    def test_no_backend_and_all_local_missing(self):
        rows=b"".join(local_event(m,started="0",native="",ok="0",skip="1") for m in H["LOCAL"])
        s=build(rows,b"",(0,0,1,4,0),backend="none")
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_backend_detection_error(self):
        s=build(base(),b"",(4,0,1,0,0),backend="")
        self.assertEqual(s["records"][3]["status"],"NOT_RUN")
    def test_full_online_error(self):
        s=build(base(),online_event("oval",helper="2",ok=0,err=1),(4,0,1,0,0),backend="oval")
        self.assertEqual(s["summary"]["exit_code"],1)
    def test_full_invalid_dual(self):
        self.invalid(base(),DB+OV,(5,1,0,0,1))
    def test_false_global_skip(self):
        self.invalid(base(),DB,(4,1,0,1,0))
    def test_counter_mismatch(self):
        self.invalid(base(),DB,(5,1,0,0,0))
    def test_single_lynis(self):
        s=build(local_event("lynis",metrics=("hardening_index",96,"warnings",0)),b"",(1,0,0,0,0),mode="lynis",backend="")
        self.assertEqual(s["summary"]["scanner_started"],1)
        self.assertEqual(sum(r["status"]=="NOT_REQUESTED" for r in s["records"]),5)
    def test_single_rkhunter(self):
        s=build(local_event("rkhunter",native="1",ok="0",warn="1",metrics=("warning_messages",3)),b"",(0,1,0,0,0),mode="rkhunter",backend="")
        self.assertEqual(s["summary"]["exit_code"],10)
    def test_single_wrong_module(self):
        self.invalid(local_event("aide"),b"",(1,0,0,0,0),mode="lynis",backend="")
    def test_preflight_all_modes(self):
        for mode in H["MODES"]:
            with self.subTest(mode=mode):
                s=build(b"",b"",(0,0,1,0,0),mode=mode,backend="preflight")
                self.assertEqual(s["summary"]["exit_code"],1)
                self.assertEqual(s["summary"]["scanner_started"],0)
                self.assertIn("audit non avviato",H["R"]["plain"](s))
    def test_preflight_reject_events(self):
        self.invalid(base(),b"",(0,0,1,0,0),backend="preflight")
    def test_preflight_offline_scope(self):
        s=build(b"",b"",(0,0,1,0,0),mode="offline",backend="preflight")
        self.assertEqual([r["status"] for r in s["records"]],["NOT_RUN"]*3+["NOT_REQUESTED"]*3)

class WrapperTests(unittest.TestCase):
    def run_wrapper(self,scenario):
        source=(ROOT/"usr/local/bin/sysguard-v2").read_text()
        names=("result_ok","result_warning","result_error","result_skipped","check_audit_coverage","full_check","report_offline_module","report_online_capture","combined_report_render","single_report_audit","preflight_report_failure")
        funcs="\n".join(re.search(r"^"+n+r"\(\) \{\n.*?^\}",source,re.M|re.S).group() for n in names)
        shell=r"""
set -uo pipefail
CONTROLS_OK=0 WARNINGS=0 ERRORS=0 SKIPPED=0 FEED_WARNINGS=0
COLOR_STDOUT=0 COLOR_ORANGE=93 VERSION=2.4-dev
LOG_FILE="$PWD/audit.log" AIDE_CONF=/etc/aide/test.conf
info() { printf '%s\n' "$*"; }
ok() { :; }; warn() { :; }; error() { :; }; log() { :; }
new_temp() { REPLY="$(mktemp "$PWD/event.XXXXXX")"; }
python_helper() {
    local helper="$1"; shift
    if [[ "$SCENARIO" == fallback && "$helper" == sysguard-report-combined.py ]]; then return 2; fi
    /usr/bin/python3 -I "$LIB/$helper" "$@"
}
module_dispatch() {
    local name="$2"
    echo "CALL:$name"
    case "$name" in
      AIDE) REPORT_CONFIG_OK=1; result_ok config; REPORT_STARTED=1; REPORT_NATIVE=5; result_warning "AIDE: differenze" ;;
      rkhunter) REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_METRICS=(warning_messages 0); result_ok "rkhunter: OK" ;;
      Lynis) REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_METRICS=(hardening_index 96 warnings 0); result_ok "Lynis: OK" ;;
    esac
}
db() {
    REPORT_STARTED=1; REPORT_NATIVE=0; REPORT_HELPER=10
    REPORT_METRICS=(raw_findings 10 unique_cves 10 report 10 review 0 ignore 0)
    result_warning "debsecan: warning"
}
vulnerability_dispatch() {
    echo CALL:vulnerability
    REPORT_BACKEND=debsecan
    report_online_capture debsecan db
}
summary() { printf 'RIEPILOGO STORICO\n' | tee -a "$LOG_FILE"; }
logging_fatal() { exit 1; }
"""
        # all calls use fake scanner functions; actual report functions and helper
        script={"normal":"full_check","fallback":"full_check","single":"single_report_audit lynis nativa required Lynis LYNIS lynis_check","preflight":"result_error preflight; preflight_report_failure --check"}[scenario]
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run(["/bin/bash","--noprofile","--norc"],input=shell+funcs+"\n"+script+"\n",cwd=d,env=dict(os.environ,LIB=str(LIB),SCENARIO=scenario),capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            self.assertIn("RIEPILOGO STORICO",(Path(d)/"audit.log").read_text())
            return p.stdout
    def test_wrapper_full(self):
        x=self.run_wrapper("normal")
        self.assertIn("RIEPILOGO AUDIT SYSGuard",x)
        self.assertEqual(re.findall(r"^CALL:(.*)$",x,re.M),["AIDE","rkhunter","vulnerability","Lynis"])
        self.assertIn("CVE univoche: 10",x)
    def test_wrapper_fallback(self):
        x=self.run_wrapper("fallback")
        self.assertIn("RIEPILOGO STORICO",x)
        self.assertEqual(len(re.findall(r"^CALL:",x,re.M)),4)
    def test_wrapper_single(self):
        x=self.run_wrapper("single")
        self.assertIn("Hardening index: 96/100",x)
        self.assertEqual(re.findall(r"^CALL:(.*)$",x,re.M),["Lynis"])
    def test_wrapper_preflight(self):
        x=self.run_wrapper("preflight")
        self.assertIn("Preflight globale fallito",x)
        self.assertNotIn("CALL:",x)
        self.assertIn("Codice uscita audit: 1",x)

if __name__=="__main__":
    unittest.main(verbosity=2)
