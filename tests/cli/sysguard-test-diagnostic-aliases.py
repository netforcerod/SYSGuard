"""Offline diagnostic CLI equivalence; real helpers with injected observations."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
CLI=ROOT/"usr/local/bin/sysguard-v2"
ALIASES={"--check-system-info":"--system-info","--check-config":"--config-check",
         "--check-doctor":"--doctor","--aide-list-profiles":"--list-aide-profiles"}
ANSI=re.compile(r"\x1b\[[0-9;]*m")
WRAPPER=r'''
import json,os,runpy,sys
from pathlib import Path
from unittest.mock import patch
from dataclasses import replace
here=Path(__file__).resolve().parent
name=Path(__file__).name
trace=Path(os.environ["SG_TRACE"])
def record(*args):
    with trace.open("a") as f: f.write(json.dumps(args)+"\n")
record(name,*sys.argv[1:])
g={"SYSGUARD_RENDER":globals()["SYSGUARD_RENDER"]} if "SYSGUARD_RENDER" in globals() else {}
m=runpy.run_path(str(here/"authentic"/name),init_globals=g)
data=dict(zip(("ID","VERSION_ID","VERSION_CODENAME"),os.environ["SG_PLATFORM"].split(":")))
mode=os.environ["SG_CONFIG"]
dep=os.environ["SG_DEP"]
def release():
    record("release")
    if os.environ["SG_RELEASE"]=="error": raise OSError("fixture release")
    return data
def forbidden(*args,**kwargs): raise AssertionError("Unexpected live observation")
if name=="sysguard-platform.py":
    with patch.dict(m["main"].__globals__,read_release=release,inventory=forbidden):
        sys.exit(m["main"]())
elif name=="sysguard-config-preflight.py":
    def reader(path,*,contents=False):
        record("read",path,contents)
        if contents:
            if mode=="unreadable": raise PermissionError()
            if mode=="invalid": raise m["TrustError"]("fixture")
            if mode=="alternate": return "[aide]\nconfig=/fixture/aide.conf\n"
            raise FileNotFoundError()
        if mode=="missing": raise FileNotFoundError()
        return None
    with patch.object(os,"geteuid",return_value=1001):
        sys.exit(m["preflight"](sys.argv[1:],reader=reader))
elif name=="sysguard-doctor.py":
    p=m["PROBE"]
    evidence=p["Evidence"]
    def inspector(c):
        state="MISSING" if (dep=="module" and c.key=="aide") or (dep=="core" and c.key=="bash") else "AVAILABLE"
        return evidence(c.key,c.role,state,"PRESENT" if state=="AVAILABLE" else state,"OWNER_VERSION")
    def inventory(platform):
        record("inventory",*platform)
        return p["inventory"](platform,inspector=inspector)
    original=m["render_plan"]
    def plan(platform,rows,emit):
        record("plan",*platform)
        meta=runpy.run_path(str(here/"authentic/sysguard-package-metadata.py"))
        def enrich(result):
            record("package_metadata",*result.package_checks)
            return tuple(meta["Metadata"](n,meta["Installed"]("NOT_INSTALLED"),
                  meta["Candidate"]("AVAILABLE","1.2-3"),"REVIEW_LOCAL_CANDIDATE") for n in result.package_checks)
        def internal(k,path):
            return evidence(k,"internal","AVAILABLE","PRESENT","NOT_CHECKED")
        return original(platform,rows,emit,enrich=enrich,inspect_internal=internal)
    with patch.dict(m["P"],read_release=release),patch.dict(m["diagnose"].__globals__,
            PROBE=dict(p,inventory=inventory),render_plan=plan):
        sys.exit(m["dependency_main"](sys.argv[1:]))
elif name=="sysguard-aide-inventory.py":
    inv=os.environ["SG_INVENTORY"]
    def inventory():
        record("aide_inventory")
        if inv=="busy": return "BUSY",[],10
        return "LOCKED",[dict(name="fixture",status="BASELINE_VALID",code=0,provenance="synthetic")],0
    with patch.object(os,"geteuid",return_value=1001 if inv=="nonroot" else 0),patch.dict(m["main"].__globals__,inventory=inventory):
        sys.exit(m["main"](sys.argv[1:]))
else: raise AssertionError(name)
'''

class DiagnosticAliases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root=Path(cls.tmp.name)
        cls.cli=cls.root/"usr/local/bin/sysguard-v2"
        cls.cli.parent.mkdir(parents=True)
        shutil.copyfile(CLI,cls.cli)
        lib=cls.root/"usr/local/lib/sysguard"
        lib.mkdir(parents=True)
        shutil.copytree(LIB,lib/"authentic",ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copyfile(LIB/"sysguard-console.py",lib/"sysguard-console.py")
        for name in ("sysguard-platform.py","sysguard-config-preflight.py","sysguard-doctor.py","sysguard-aide-inventory.py"):
            (lib/name).write_text(WRAPPER)
        cls.trace=cls.root/"trace.jsonl"

    def run_cli(self,command,*args,platform="debian:12:bookworm",config="normal",dep="normal",release="ok",inventory="nonroot"):
        self.trace.write_text("")
        env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TERM":"xterm-256color","HOME":str(self.root),
             "SG_TRACE":str(self.trace),"SG_PLATFORM":platform,"SG_CONFIG":config,
             "SG_DEP":dep,"SG_RELEASE":release,"SG_INVENTORY":inventory}
        p=subprocess.run(["/bin/bash",str(self.cli),command,*args],env=env,capture_output=True,text=True,timeout=20)
        return (p.returncode,p.stdout,p.stderr,[json.loads(line) for line in self.trace.read_text().splitlines()])

    def equivalent(self,canonical,expected,*args,**kw):
        a=self.run_cli(canonical,*args,**kw)
        b=self.run_cli(ALIASES[canonical],*args,**kw)
        self.assertEqual(a,b)
        self.assertEqual(a[0],expected,a)
        return a

    def test_system_info_debian(self):
        _,out,_,trace=self.equivalent("--check-system-info",0)
        self.assertIn("Backend previsto: debsecan",out)
        self.assertEqual(trace,[["sysguard-platform.py","--system-info"],["release"]])
    def test_system_info_ubuntu(self):
        _,out,_,_=self.equivalent("--check-system-info",0,platform="ubuntu:24.04:noble")
        self.assertIn("Backend previsto: oval",out)
    def test_system_info_unverified(self):
        self.equivalent("--check-system-info",10,platform="debian:99:fixture")
    def test_system_info_unsupported(self):
        self.equivalent("--check-system-info",1,platform="fedora:42:")
    def test_system_info_release_error(self):
        self.equivalent("--check-system-info",1,release="error")
    def test_config_legacy(self):
        _,out,_,trace=self.equivalent("--check-config",0,"--conf-aide=legacy")
        self.assertIn("METADATA_OK",out)
        self.assertEqual(trace[0],["sysguard-config-preflight.py","--conf-aide=legacy"])
    def test_config_alternate(self):
        _,out,_,_=self.equivalent("--check-config",10,config="alternate")
        self.assertIn("AIDE_CONTRACT_PENDING",out)
    def test_config_unreadable(self):
        _,out,_,_=self.equivalent("--check-config",10,config="unreadable")
        self.assertIn("UNKNOWN",out)
    def test_config_missing_path(self):
        self.equivalent("--check-config",1,config="missing")
    def test_config_invalid_option(self):
        _,_,_,trace=self.equivalent("--check-config",2,"--invalid")
        self.assertEqual(trace,[["sysguard-config-preflight.py","--invalid"]])
    def test_doctor_default(self):
        _,out,_,trace=self.equivalent("--check-doctor",0)
        self.assertIn("Esito Doctor: 0",out)
        self.assertNotIn("PIANO DI RISOLUZIONE",out)
        self.assertEqual(sum(r[0]=="inventory" for r in trace),1)
        self.assertFalse(any(r[0]=="plan" for r in trace))
    def test_doctor_plan(self):
        _,out,_,trace=self.equivalent("--check-doctor",0,"--plan","--conf-aide=legacy")
        self.assertIn("PIANO DI RISOLUZIONE",out)
        self.assertEqual(sum(r[0]=="inventory" for r in trace),1)
        self.assertIn(["sysguard-doctor.py","--doctor","--plan"],trace)
        self.assertIn(["sysguard-config-preflight.py","--conf-aide=legacy"],trace)
    def test_doctor_module_missing(self):
        _,out,_,trace=self.equivalent("--check-doctor",10,"--plan",dep="module")
        self.assertIn("CHECK_PACKAGE",out)
        self.assertEqual(sum(r[0]=="inventory" for r in trace),1)
        self.assertIn(["package_metadata","aide"],trace)
    def test_doctor_core_missing(self):
        self.equivalent("--check-doctor",1,dep="core")
    def test_doctor_config_error_priority(self):
        _,out,_,trace=self.equivalent("--check-doctor",1,config="invalid",dep="module")
        self.assertIn("Esito Doctor: 1",out)
        self.assertEqual(sum(r[0]=="inventory" for r in trace),1)
    def test_doctor_config_usage_blocks_probe(self):
        _,_,_,trace=self.equivalent("--check-doctor",2,"--invalid")
        self.assertEqual(trace,[["sysguard-config-preflight.py","--invalid"]])
    def test_doctor_duplicate_plan(self):
        _,_,_,trace=self.equivalent("--check-doctor",2,"--plan","--plan")
        self.assertEqual(trace,[])
    def test_aide_inventory_nonroot(self):
        _,out,_,trace=self.equivalent("--aide-list-profiles",10)
        self.assertIn("UNVERIFIED_ACCESS",out)
        self.assertEqual(trace,[["sysguard-aide-inventory.py"]])
    def test_aide_inventory_verbose(self):
        _,out,_,trace=self.equivalent("--aide-list-profiles",0,"--verbose",inventory="root")
        self.assertIn("BASELINE_VALID",out)
        self.assertIn("provenance: 'synthetic'",out)
        self.assertIn(["aide_inventory"],trace)
    def test_aide_inventory_busy(self):
        _,out,_,_=self.equivalent("--aide-list-profiles",10,inventory="busy")
        self.assertIn("Snapshot: BUSY",out)
    def test_aide_inventory_usage(self):
        self.equivalent("--aide-list-profiles",2,"--invalid")
    def test_color_equivalence(self):
        for command,rc,opts in (("--check-system-info",0,()),("--check-config",0,()),
                                ("--check-doctor",10,("--plan",)),("--aide-list-profiles",10,())):
            with self.subTest(command=command):
                a=self.equivalent(command,rc,*opts,"--color=always",dep="module")
                b=self.equivalent(command,rc,*opts,"--color=never",dep="module")
                self.assertIn("\x1b[",a[1])
                self.assertEqual((ANSI.sub("",a[1]),ANSI.sub("",a[2]),a[3]),(b[1],b[2],b[3]))
    def test_report_rejected_without_helpers(self):
        for command in ALIASES:
            with self.subTest(command=command):
                _,_,_,trace=self.equivalent(command,2,"--report=/fixture/forbidden.json")
                self.assertEqual(trace,[])
    def test_duplicate_color_rejected(self):
        _,_,_,trace=self.equivalent("--check-doctor",2,"--color=never","--color=always")
        self.assertEqual(trace,[])

if __name__=="__main__":
    unittest.main(verbosity=2)
