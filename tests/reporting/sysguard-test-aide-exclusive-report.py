import copy
import json
import runpy
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
B=runpy.run_path(str(LIB/"sysguard-report-combined.py"))
P=runpy.run_path(str(LIB/"sysguard-report-publish-cli.py"))
R=B["R"]
SCHEMA=json.loads((ROOT/"REPORT-SCHEMA-v5.json").read_text())
Draft202012Validator.check_schema(SCHEMA)
V=Draft202012Validator(SCHEMA,format_checker=FormatChecker())

def event(module="aide",started=1,native=0,extra=1,ok=2,warn=0,err=0,skip=0,metrics=None):
    flat=[z for kv in (metrics or {}).items() for z in kv]
    fields=[module,"fixture",started,"Synthetic evidence",native,"",extra,ok,warn,err,skip,len(flat),*flat]
    return ("\0".join(str(x) for x in fields)+"\0").encode()

def build(data=b"", *, ok=0,warn=0,err=0,skip=0,backend="",online=b"",mode="aide"):
    return B["build"](data,online,("2026-01-01T00:00:00+00:00",1000000),"2.4.7-dev","/lab/aide.log",mode,backend,
        dict(zip(B["M"]["COUNTERS"],(ok,warn,err,skip,0))),
        ended=("2026-01-01T00:00:01+00:00",2000000),host="lab",os_info={"ID":"debian","VERSION_ID":"12"},arch="amd64",run_id="aide-exclusive")

def finalize(s,cleanup="OK",lock="OK"):
    rc=s["summary"]["exit_code"]
    return P["finalize"](s,rc,rc if cleanup==lock=="OK" else 1,cleanup,lock)

class AideReportTests(unittest.TestCase):
    def assert_report(self,s,status,rc,started):
        result=finalize(s)
        V.validate(result)
        self.assertEqual((s["mode"],s["scope"],s["schema_version"]),("aide","host",5))
        self.assertEqual((s["summary"]["status"],s["summary"]["exit_code"],s["summary"]["scanner_started"]),(status,rc,started))
        self.assertEqual(len(s["records"]),6)
        for r in s["records"]:
            if r["module"]!="aide":
                self.assertEqual((r["status"],r["started"],r["assurance"],r["metrics"]),("NOT_REQUESTED",False,"not_assessed",{}))
        return result

    def test_clean(self):
        self.assert_report(build(event(metrics={"added":0,"removed":0,"changed":0}),ok=2),"OK",0,1)
    def test_warning(self):
        self.assert_report(build(event(native=1,ok=1,warn=1,metrics={"added":3}),ok=1,warn=1),"WARNING",10,1)
    def test_native_error(self):
        s=build(event(native=14,ok=1,err=1),ok=1,err=1)
        self.assert_report(s,"ERROR",1,1)
        self.assertEqual(s["records"][0]["native_exit"],14)
        self.assertEqual(s["records"][0]["metrics"],{})
    def test_not_started_error(self):
        self.assert_report(build(event(started=0,native="",extra=0,ok=0,err=1),err=1),"ERROR",1,0)
    def test_preflight(self):
        s=build(err=1,backend="preflight")
        self.assert_report(s,"ERROR",1,0)
        self.assertEqual(s["records"][0]["status"],"NOT_RUN")
        self.assertEqual(s["duration_ms"],0)
    def test_unknown_metrics(self):
        s=build(event(),ok=2)
        self.assert_report(s,"OK",0,1)
        self.assertEqual(s["records"][0]["metrics"],{})
    def test_cleanup_error(self):
        s=build(event(),ok=2)
        baseline=copy.deepcopy(s)
        f=finalize(s,cleanup="ERROR")
        V.validate(f)
        self.assertEqual(f["finalization"]["process_exit_if_saved"],1)
        self.assertEqual(f["summary"]["exit_code"],0)
        self.assertEqual(s,baseline)
    def test_lock_unverified(self):
        f=finalize(build(event(),ok=2),lock="NOT_VERIFIED")
        V.validate(f)
        self.assertEqual(f["finalization"]["process_exit_if_saved"],1)
    def test_render(self):
        self.assertIn("Integrita filesystem (AIDE)",R["plain"](finalize(build(event(),ok=2))))
    def test_wrong_module(self):
        with self.assertRaises(ValueError): build(event(module="lynis"),ok=2)
    def test_extra_event(self):
        with self.assertRaises(ValueError): build(event()+event(),ok=4)
    def test_online(self):
        with self.assertRaises(ValueError): build(event(),ok=2,online=b"unexpected")
    def test_wrong_backend(self):
        with self.assertRaises(ValueError): build(event(),ok=2,backend="oval")
    def test_counter_mismatch(self):
        with self.assertRaises(ValueError): build(event(),ok=1)
    def test_skipped(self):
        with self.assertRaises(ValueError): build(event(started=0,native="",extra=0,ok=0,skip=1),skip=1)
    def test_preflight_events(self):
        with self.assertRaises(ValueError): build(event(),err=1,backend="preflight")
    def test_forged_outside_scope(self):
        for changes in ({"status":"ERROR"}, {"metrics":{"warning_messages":None}}, {"configuration":"fixture"}):
            with self.subTest(changes=changes):
                f=finalize(build(event(),ok=2))
                f["records"][1].update(changes)
                with self.assertRaises(ValueError): R["verified"](f)
                self.assertFalse(V.is_valid(f))
    def test_forged_preflight(self):
        f=finalize(build(err=1,backend="preflight"))
        f["records"][0]["configuration"]="fixture"
        with self.assertRaises(ValueError): R["verified"](f)
        self.assertFalse(V.is_valid(f))
    def test_hardening_v3(self):
        s=build(event("rkhunter",extra=0,ok=1)+event("lynis",extra=0,ok=1),ok=2,mode="check-hardening")
        self.assertEqual(s["schema_version"],3)
        Draft202012Validator(json.loads((ROOT/"REPORT-SCHEMA-v3.json").read_text()),format_checker=FormatChecker()).validate(finalize(s))
    def test_single_legacy_v1(self):
        s=build(event("lynis",extra=0,ok=1),ok=1,mode="lynis")
        self.assertEqual(s["schema_version"],1)
        Draft202012Validator(json.loads((ROOT/"REPORT-SCHEMA-v1.json").read_text()),format_checker=FormatChecker()).validate(finalize(s))

if __name__=="__main__":
    unittest.main(verbosity=2)

