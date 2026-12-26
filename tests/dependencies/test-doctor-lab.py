"""Contract tests for the proposed Doctor; no native scanners or real configs."""
import contextlib
from dataclasses import replace
import io
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE.parents[1]/"usr/local/lib/sysguard/sysguard-doctor.py"))
P=M["PROBE"]
D12=("debian","12","bookworm")
U22=("ubuntu","22.04","jammy")
DATA={"ID":"debian","VERSION_ID":"12","VERSION_CODENAME":"bookworm"}
Evidence=P["Evidence"]
status=M["dependency_status"]


def fixture(platform=D12):
    return P["inventory"](platform,lambda cap:Evidence(cap.key,cap.role,"AVAILABLE","PRESENT","OWNER_VERSION",
                    packages=(("fixture","1"),),candidates=cap.packages))


def change(key,state,rows=None):
    if rows is None: rows=fixture()
    return tuple(replace(r,state=state) if r.key==key else r for r in rows)


class Doctor(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(status("TARGET",fixture()),0)
    def test_core_missing(self):
        self.assertEqual(status("TARGET",change("python","MISSING")),1)
    def test_core_invalid(self):
        self.assertEqual(status("TARGET",change("flock","INVALID")),1)
    def test_core_unverified(self):
        self.assertEqual(status("TARGET",change("bash","UNVERIFIED")),1)
    def test_core_version_unknown(self):
        self.assertEqual(status("TARGET",change("coreutils","VERSION_UNKNOWN")),10)
    def test_optional_missing(self):
        self.assertEqual(status("TARGET",change("aide","MISSING")),10)
    def test_optional_invalid(self):
        self.assertEqual(status("TARGET",change("rkhunter","INVALID")),10)
    def test_management_missing(self):
        self.assertEqual(status("TARGET",change("apt","MISSING")),10)
    def test_development_missing_not_blocking(self):
        self.assertEqual(status("TARGET",change("jsonschema","MISSING")),0)
    def test_docs_missing_not_blocking(self):
        self.assertEqual(status("TARGET",change("man","MISSING")),0)
    def test_missing_ca(self):
        self.assertEqual(status("TARGET",change("tls-ca","INVALID")),10)
    def test_ubuntu_exclusion(self):
        self.assertEqual(status("TARGET",fixture(U22)),0)
        self.assertEqual(dict((m,s) for m,s,_ in M["module_coverage"](U22,fixture(U22)))["debsecan"],"NOT_APPLICABLE")
    def test_platform_unverified(self):
        self.assertEqual(status("UNVERIFIED",fixture()),10)
    def test_unsupported(self):
        self.assertEqual(status("UNSUPPORTED",fixture()),1)
    def test_missing_core_evidence(self):
        self.assertEqual(status("TARGET",()),1)
    def test_missing_optional_evidence(self):
        self.assertEqual(status("TARGET",tuple(r for r in fixture() if r.key!="aide")),1)
    def test_missing_auxiliary_evidence(self):
        self.assertEqual(status("TARGET",tuple(r for r in fixture() if r.key!="python3-apt")),1)
    def test_duplicates(self):
        rows=fixture()
        self.assertEqual(status("TARGET",rows+(rows[0],)),1)
    def test_core_excluded(self):
        self.assertEqual(status("TARGET",change("bash","NOT_APPLICABLE")),1)
    def test_unknown_state(self):
        self.assertEqual(status("TARGET",change("bash","OK")),1)
    def test_unknown_role(self):
        rows=fixture()
        self.assertEqual(status("TARGET",(replace(rows[0],role="other"),)+rows[1:]),1)
    def test_combine(self):
        for inputs,rc in (((0,0),0),((0,10),10),((10,1),1),((2,0),2),((7,0),1)):
            self.assertEqual(M["combine"](*inputs),rc)
    def test_coverage_complete(self):
        self.assertTrue(all(s=="ELIGIBLE" for _,s,_ in M["module_coverage"](D12,fixture())))
    def test_coverage_auxiliary_missing(self):
        result={m:(s,i) for m,s,i in M["module_coverage"](D12,change("python3-apt","MISSING"))}
        self.assertEqual(result["debsecan"],("REVIEW",(("python3-apt","MISSING"),)))
        self.assertEqual(result["oval"],("ELIGIBLE",()))
    def test_coverage_absent_evidence(self):
        result={m:(s,i) for m,s,i in M["module_coverage"](D12,())}
        self.assertEqual(result["aide"][0],"REVIEW")
    def test_parse_color(self):
        args,emit=M["parse_color"](["--color=never","--conf-aide=legacy"],{})
        self.assertEqual(args,["--conf-aide=legacy"])
        out=io.StringIO()
        with contextlib.redirect_stdout(out): emit("ok","test")
        self.assertEqual(out.getvalue(),"test\n")
    def test_bad_color(self):
        for args in (["--color"],["--color=maybe"],["--color=never","--color=always"]):
            with self.assertRaises(ValueError): M["parse_color"](args)
    def test_color_equivalence(self):
        outputs=[]
        for mode in ("always","never"):
            out=io.StringIO()
            _,emit=M["parse_color"](["--color="+mode],{"TERM":"xterm-256color"})
            with contextlib.redirect_stdout(out):
                self.assertEqual(M["render_inventory"](DATA,change("aide","MISSING"),emit),10)
            outputs.append(out.getvalue())
        self.assertIn("\x1b[",outputs[0])
        self.assertEqual(re.sub(r"\x1b\[[0-9;]*m","",outputs[0]),outputs[1])
    def test_metadata_controls(self):
        self.assertEqual(M["safe"]("x\x1b\ny"),"x??y")
    def test_config_error_before_inventory(self):
        # Substitute only preflight; reject unknown syntax without probing host.
        main=M["main"]
        with patch.object(runpy,"run_path",return_value={"preflight":lambda args:2}),patch.dict(main.__globals__,{"PROBE":{"inventory":lambda p:self.fail("probe was called")}}):
            self.assertEqual(main(["--color=never","--bad"]),2)
    def test_bootstrap_missing_python(self):
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/"doctor-lab.sh"
            script.write_text((HERE/"doctor-lab.sh").read_text().replace("/usr/bin/python3",str(Path(d)/"missing")))
            r=subprocess.run(["/bin/bash",str(script)],capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,1)
            self.assertIn("assente o non eseguibile",r.stderr)
            script.write_text((HERE.parents[1]/"usr/local/bin/sysguard-v2").read_text().replace("/usr/bin/python3",str(Path(d)/"missing")))
            r=subprocess.run(["/bin/bash",str(script),"--doctor"],capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,1)
            self.assertIn("Python di sistema assente",r.stderr)
            self.assertNotIn("CONFIGURAZIONI",r.stdout)
            self.assertEqual(subprocess.run(["/bin/bash",str(script),"--version"],capture_output=True,text=True).stdout,
                             "SYSGuard v2.4.5\n")
    def test_bootstrap_unusable_python(self):
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/"doctor-lab.sh"
            script.write_text((HERE/"doctor-lab.sh").read_text().replace("/usr/bin/python3","/bin/false"))
            r=subprocess.run(["/bin/bash",str(script)],capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,1)
            self.assertIn("non utilizzabile",r.stderr)
    def test_bootstrap_missing_helper(self):
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/"doctor-lab.sh"
            script.write_text((HERE/"doctor-lab.sh").read_text())
            r=subprocess.run(["/bin/bash",str(script)],capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,1)
            self.assertIn("Helper Doctor",r.stderr)

if __name__=="__main__":
    unittest.main(verbosity=2)
