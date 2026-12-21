#!/usr/bin/python3
import runpy
import unittest
import json
from pathlib import Path

M=runpy.run_path(str(Path(__file__).with_name("sysguard-report-model.py")))
aggregate=M["aggregate"]
snapshot=M["snapshot"]
ContractError=M["ContractError"]

def row(module="aide",status="OK",assurance="normal",started=True,metrics=None,**kw):
    return dict(module=module,status=status,assurance=assurance,started=started,
                reason="Test sintetico",metrics=metrics or {},**kw)

def omitted(module,status="NOT_REQUESTED"):
    return row(module,status,"not_assessed",False)

def sample(**changes):
    data=dict(run_id="lab-01",host="AuditLab",mode="offline",
        log_path="/var/log/sysguard-v2.log",sysguard_version="2.4-dev",
        platform=dict(id="debian",version="12",codename="bookworm",arch="x86_64"),
        started_utc="2026-12-20T15:00:00Z",finished_utc="2026-12-20T15:01:00Z",
        duration_ms=60000,records=[row(),row("rkhunter","WARNING",metrics={"warning_messages":3}),
        row("lynis",metrics={"hardening_index":96,"warnings":0}),omitted("debsecan"),omitted("oval"),omitted("cve_correlation")])
    data.update(changes)
    return data

class TestModel(unittest.TestCase):
    def invalid(self,rows,**kw):
        with self.assertRaises(ContractError): aggregate(rows,**kw)
    def test_clean(self):
        a=aggregate([row()])
        self.assertEqual((a["status"],a["exit_code"],a["scanner_started"]),("OK",0,1))
    def test_warning(self):
        a=aggregate([row(status="WARNING")])
        self.assertEqual((a["status"],a["exit_code"],a["counters"]["warnings"]),("WARNING",10,1))
    def test_error_before_start(self):
        a=aggregate([row(status="ERROR",assurance="not_assessed",started=False)])
        self.assertEqual((a["exit_code"],a["scanner_started"]),(1,0))
    def test_optional_skip(self):
        a=aggregate([row(),omitted("lynis","SKIPPED")])
        self.assertEqual((a["status"],a["exit_code"],a["counters"]["skipped"]),("PARTIAL",10,1))
    def test_not_applicable(self):
        a=aggregate([row(),omitted("debsecan","NOT_APPLICABLE")])
        self.assertEqual(a["exit_code"],0)
    def test_offline_snapshot(self):
        s=snapshot(**sample())
        self.assertEqual(s["summary"]["counters"],dict(controls_ok=2,warnings=1,errors=0,skipped=0,feed_warnings=0))
        self.assertEqual(json.loads(json.dumps(s)),s)
    def test_debian_compat_11(self):
        a=aggregate([row("oval","OK","reserve",helper_exit=11)])
        self.assertEqual((a["status"],a["exit_code"],a["counters"]["controls_ok"],a["counters"]["feed_warnings"]),("RESERVE",10,1,1))
    def test_debian_compat_12(self):
        a=aggregate([row("oval","WARNING","reserve",helper_exit=12)])
        self.assertEqual((a["counters"]["warnings"],a["counters"]["feed_warnings"]),(1,1))
    def test_oval_strict(self):
        for status,rc in (("OK",0),("WARNING",10)):
            self.assertEqual(aggregate([row("oval",status,helper_exit=rc)])["exit_code"],rc)
    def test_oval_inconsistent(self):
        self.invalid([row("oval","OK","reserve",helper_exit=0)])
    def test_correlation_not_counted(self):
        a=aggregate([row("debsecan"),row("oval",helper_exit=0),row("cve_correlation")])
        self.assertEqual((a["counters"]["controls_ok"],a["scanner_started"]),(2,2))
    def test_correlation_error(self):
        a=aggregate([row("debsecan"),row("cve_correlation","ERROR","not_assessed")])
        self.assertEqual(a["exit_code"],1)
    def test_correlation_set_math(self):
        metrics=dict(unique_debsecan=10,unique_oval=2,common=1,only_debsecan=9,only_oval=1,union=11)
        rows=[row(),row("cve_correlation",metrics=metrics)]
        self.assertEqual(aggregate(rows)["exit_code"],0)
        metrics["union"]=12
        self.invalid(rows)
    def test_no_coverage(self):
        self.invalid([omitted("lynis","SKIPPED")])
        self.assertEqual(aggregate([omitted("lynis","SKIPPED")],global_errors=1)["exit_code"],1)
    def test_preflight_block(self):
        self.invalid([row(),omitted("lynis","NOT_RUN")])
        self.assertTrue(aggregate([omitted("lynis","NOT_RUN")],global_errors=1)["incomplete"])
    def test_fatal(self):
        a=aggregate([row()],fatal=True)
        self.assertEqual((a["exit_code"],a["incomplete"]),(1,True))
    def test_status_precedence(self):
        rows=[row(status="WARNING"),omitted("lynis","SKIPPED"),row("oval","OK","reserve",helper_exit=11)]
        self.assertEqual(aggregate(rows)["status"],"PARTIAL")
        self.assertEqual(aggregate(rows,global_errors=1)["status"],"ERROR")
    def test_missing_metric_is_not_zero(self):
        a=sample()
        a["records"][2]["metrics"]={"hardening_index":None}
        self.assertIsNone(snapshot(**a)["records"][2]["metrics"]["hardening_index"])
    def test_bad_metric(self):
        for value in (True,-1,1.5,"0"):
            self.invalid([row(metrics={"added":value})])
    def test_hardening_bound(self):
        self.invalid([row("lynis",metrics={"hardening_index":101})])
    def test_actions_math(self):
        good=row("debsecan",metrics={"raw_findings":5,"report":2,"review":1,"ignore":2})
        self.assertEqual(aggregate([good])["exit_code"],0)
        good["metrics"]["ignore"]=0
        self.invalid([good])
    def test_no_metrics_for_unrun(self):
        self.invalid([row("lynis","NOT_RUN","not_assessed",False,{"warnings":0})],global_errors=1)
    def test_no_ansi(self):
        r=row()
        r["reason"]="\x1b[31mWarning"
        self.invalid([r])
    def test_duplicate(self):
        self.invalid([row(),row()])
    def test_offline_leak(self):
        a=sample()
        a["records"][4]=row("oval",helper_exit=0)
        with self.assertRaises(ContractError): snapshot(**a)
    def test_incomplete_inventory(self):
        a=sample()
        a["records"].pop()
        with self.assertRaises(ContractError): snapshot(**a)
    def test_unsafe_id(self):
        with self.assertRaises(ContractError): snapshot(**sample(run_id="../test"))
    def test_snapshot_detached(self):
        a=sample()
        s=snapshot(**a)
        a["records"][0]["status"]="ERROR"
        self.assertEqual(s["records"][0]["status"],"OK")
    def test_timing(self):
        with self.assertRaises(ContractError): snapshot(**sample(started_utc="not a date"))
        with self.assertRaises(ContractError): snapshot(**sample(duration_ms=-1))
    def test_invalid_state(self):
        self.invalid([row(status="SAFE")])
        self.invalid([row(status=[])])
    def test_oval_metric_bound(self):
        self.invalid([row("oval",helper_exit=0,metrics={"feed_definitions":1,"positive_definitions":2})])

if __name__=="__main__":
    unittest.main(verbosity=2)
