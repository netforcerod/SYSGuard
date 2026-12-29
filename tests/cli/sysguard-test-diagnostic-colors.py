"""Typed rendering of diagnostics only; no scans, no live AIDE access."""
import contextlib
import io
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
CLI=ROOT/"usr/local/bin/sysguard-v2"
R=runpy.run_path(str(LIB/"sysguard-console.py"))
ANSI=re.compile(r"\x1b\[[0-9;]*m")
ESC="\x1b"

def capture(fn):
    out,err=io.StringIO(),io.StringIO()
    with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
        rc=fn()
    return rc,out.getvalue(),err.getvalue()

class DiagnosticsTests(unittest.TestCase):
    def module(self,name,enabled=True):
        return runpy.run_path(str(LIB/name),
            init_globals={"SYSGUARD_RENDER":R["renderer"](enabled,enabled,"38;5;208")})
    def platform(self,enabled=True,mode="--doctor"):
        m=self.module("sysguard-platform.py",enabled)
        data={"ID":"debian","VERSION_ID":"12","VERSION_CODENAME":"bookworm"}
        rows=[("Bash","AVAILABLE","/bin/bash","5",True),
              ("AIDE","MISSING","-","-",False),
              ("AWK","VERSION_UNKNOWN","/usr/bin/awk","-",True),
              ("dpkg","MISSING","-","-",True),
              ("debsecan","NOT_APPLICABLE","-","-",False)]
        with mock.patch.dict(m["main"].__globals__,{"read_release":lambda:data,"inventory":lambda b:rows}),mock.patch.object(sys,"argv",["platform",mode]):
            return capture(m["main"])
    def test_platform_colors(self):
        rc,out,err=self.platform()
        self.assertEqual(rc,1);self.assertEqual(err,"")
        self.assertIn(ESC+"[1;96mSYSGuard v2.4.7 - diagnostica piattaforma"+ESC+"[0m",out)
        self.assertIn(ESC+"[1;92mBash",out)
        self.assertIn(ESC+"[38;5;208mAIDE",out)
        self.assertIn(ESC+"[38;5;208mAWK",out)
        self.assertIn(ESC+"[31mdpkg",out)
        self.assertIn("\ndebsecan ",out)
        self.assertEqual(ANSI.sub("",out),self.platform(False)[1])
    def test_platform_backend_unchanged(self):
        self.assertEqual(self.platform(True,"--backend"),(0,"debsecan\n",""))
    def test_config_colors(self):
        def read(path,*,contents=False):
            if contents: return "[aide]\nconfig=/example/aide.conf\n[rkhunter]\nconfig=/example/rkhunter.conf\n"
            if "aide" in path: return None
            raise FileNotFoundError()
        def run(enabled):
            m=self.module("sysguard-config-preflight.py",enabled)
            return capture(lambda:m["preflight"]([],reader=read))
        rc,out,_=run(True)
        self.assertEqual(rc,1)
        self.assertIn(ESC+"[1;96m=== CONFIGURAZIONI",out)
        self.assertIn(ESC+"[38;5;208mAIDE_CONTRACT_PENDING",out)
        self.assertIn(ESC+"[31mINVALID_PATH",out)
        self.assertIn("\nlynis ",out)
        self.assertEqual(ANSI.sub("",out),run(False)[1])
    def test_config_columns_all_origins(self):
        for enabled in (False,True):
            m=self.module("sysguard-config-preflight.py",enabled)
            def reader(path,*,contents=False):
                if contents: return "[rkhunter]\nconfig=/example/rkhunter.conf\n"
                return None
            rc,out,_=capture(lambda:m["preflight"](["--conf-lynis=default"],reader=reader))
            self.assertEqual(rc,0)
            rows=[line for line in ANSI.sub("",out).splitlines() if re.match(r"^(aide|rkhunter|lynis) +origine=",line)]
            self.assertEqual(len(rows),3)
            paths=[line for line in ANSI.sub("",out).splitlines() if line.lstrip().startswith("Percorso:")]
            self.assertEqual(len(paths),2)
            self.assertTrue(all(line.index("Percorso:")==rows[0].index("origine=") for line in paths))
            for column in ("origine=","modalita=","stato="):
                self.assertEqual(len({line.index(column) for line in rows}),1,column)
            if enabled:
                self.assertIn("stato="+ESC+"[1;92mMETADATA_OK"+ESC+"[0m",out)
                self.assertIn("\n"+rows[0].split("stato=")[0]+"stato=",out)
                self.assertIn(rows[2]+"\n",out)
            self.assertRegex(rows[0],r"origine=default +modalita=legacy +stato=METADATA_OK$")
            self.assertRegex(rows[1],r"origine=central +modalita=path +stato=METADATA_OK$")
            self.assertRegex(rows[2],r"origine=cli +modalita=native +stato=NATIVE_DELEGATED$")
        m=self.module("sysguard-config-preflight.py",False)
        def unreadable(path,*,contents=False):
            raise PermissionError()
        with mock.patch.object(os,"geteuid",return_value=1000):
            rc,out,_=capture(lambda:m["preflight"]([],reader=unreadable))
        self.assertEqual(rc,10)
        rows=[line for line in out.splitlines() if re.match(r"^(aide|rkhunter|lynis) +origine=",line)]
        self.assertEqual(len(rows),3)
        self.assertTrue(all(re.search(r"origine=unknown +modalita=unknown +stato=UNKNOWN$",line) for line in rows))
        for column in ("origine=","modalita=","stato="):
            self.assertEqual(len({row.index(column) for row in rows}),1)
    def test_diagnostic_version_matches_cli(self):
        helptext=subprocess.run(["/bin/bash",str(CLI),"--help"],capture_output=True,text=True,check=True).stdout
        expected=helptext.splitlines()[0]+" - diagnostica piattaforma"
        for mode in ("--system-info","--doctor"):
            _,out,_=self.platform(False,mode)
            self.assertEqual(out.splitlines()[0],expected)
            self.assertNotIn("diagnostica sperimentale",out)
        self.assertEqual(self.platform(False,"--backend"),(0,"debsecan\n",""))
    def test_nonroot_inventory(self):
        m=self.module("sysguard-aide-inventory.py")
        with mock.patch.object(os,"geteuid",return_value=1000):
            rc,out,err=capture(lambda:m["main"]([]))
        self.assertEqual((rc,err),(10,""))
        self.assertIn(ESC+"[38;5;208mUNVERIFIED_ACCESS",out)
        self.assertIn(ESC+"[38;5;208m[WARNING] Rieseguire",out)
    def test_inventory_states_and_plain_equivalence(self):
        rows=[dict(name="legacy",status="LEGACY_PRESENT_NON_ATTESTED",code=0),
              dict(name="test",status="BASELINE_VALID",code=0),
              dict(name="pending",status="CANDIDATE_PRESENT",code=10),
              dict(name="empty",status="UNATTESTED_DIRECTORY",code=10),
              dict(name="bad",status="JOURNAL_PENDING",code=1)]
        def run(enabled,lock):
            m=self.module("sysguard-aide-inventory.py",enabled)
            with mock.patch.object(os,"geteuid",return_value=0),mock.patch.dict(m["main"].__globals__,{"inventory":lambda:(lock,rows,1)}):
                return capture(lambda:m["main"](["--verbose"]))
        rc,out,_=run(True,"LOCKED")
        self.assertEqual(rc,1)
        self.assertIn("\nlegacy | legacy",out)
        self.assertIn(ESC+"[1;92mgestito | test",out)
        self.assertIn(ESC+"[93mgestito | pending",out)
        self.assertIn(ESC+"[38;5;208mgestito | empty",out)
        self.assertIn(ESC+"[31mgestito | bad",out)
        self.assertEqual(ANSI.sub("",out),run(False,"LOCKED")[1])
        self.assertIn(ESC+"[38;5;208mgestito | test",run(True,"UNSYNCHRONIZED")[1])
    def test_streams_independent(self):
        emit=R["renderer"](True,False,"93")
        def fn():
            emit("ok","stdout");emit("error","stderr",file=sys.stderr);return 0
        self.assertEqual(capture(fn),(0,ESC+"[1;92mstdout"+ESC+"[0m\n","stderr\n"))
    def test_orange_fallback(self):
        _,out,_=capture(lambda:R["renderer"](True,True,"93")("reserve","test"))
        self.assertEqual(out,ESC+"[93mtest"+ESC+"[0m\n")
    def test_wrapper_rejects_machine_paths(self):
        for args in (["1","1","93","sysguard-audit-plan.py","--transport","--offline"],
                     ["1","1","93","sysguard-platform.py","--backend"],
                     ["1","1","93","../../evil.py"]):
            self.assertEqual(capture(lambda:R["main"](args))[0],2)
    def test_cli_pipeline_plain_equivalence(self):
        a=subprocess.run(["/bin/bash",str(CLI),"--system-info","--color=always"],capture_output=True,text=True)
        b=subprocess.run(["/bin/bash",str(CLI),"--system-info","--color=never"],capture_output=True,text=True)
        self.assertEqual(a.returncode,b.returncode)
        self.assertIn(ESC+"[1;96m",a.stdout)
        self.assertEqual(ANSI.sub("",a.stdout),b.stdout)
        self.assertNotIn(ESC,b.stdout)
    def test_cli_inventory_invalid_colored_stderr(self):
        p=subprocess.run(["/bin/bash",str(CLI),"--list-aide-profiles","--color=always","--invalid"],capture_output=True,text=True)
        self.assertEqual(p.returncode,2)
        self.assertIn(ESC+"[31m[ERROR]",p.stderr)
        self.assertEqual(p.stdout,"")
    def test_cli_no_color_pipe(self):
        p=subprocess.run(["/bin/bash",str(CLI),"--system-info"],capture_output=True,text=True)
        self.assertNotIn(ESC,p.stdout+p.stderr)
    def test_unrelated_audit_helper_not_wrapped(self):
        s=CLI.read_text()
        # The operational configuration hooks always call the uncolored helpers.
        for name in ("rkhunter_config_metadata","lynis_config_metadata","python_helper","load_audit_plan"):
            m=re.search(r"^"+name+r"\(\) \{\n.*?^\}",s,re.M|re.S)
            self.assertIsNotNone(m,name)
            self.assertNotIn("sysguard-console.py",m.group())
if __name__=="__main__":
    unittest.main(verbosity=2)
