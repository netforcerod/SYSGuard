"""C3: advisory Doctor and CLI routing; native audit and package calls mocked."""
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

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
M=runpy.run_path(str(LIB/"sysguard-doctor.py"))
R=runpy.run_path(str(LIB/"sysguard-repair-plan.py"))
P=runpy.run_path(str(LIB/"sysguard-package-metadata.py"))
A=runpy.run_path(str(LIB/"sysguard-audit-dependencies.py"))
D12=("debian","12","bookworm")
U22=("ubuntu","22.04","jammy")
DATA={"ID":"debian","VERSION_ID":"12","VERSION_CODENAME":"bookworm"}
Evidence=M["PROBE"]["Evidence"]


def fixture(platform=D12,**changes):
    rows=M["PROBE"]["inventory"](platform,lambda c: Evidence(c.key,c.role,"AVAILABLE","PRESENT","OWNER_VERSION"))
    return tuple(replace(r,state=changes[r.key],runtime=changes[r.key]) if r.key in changes else r for r in rows)


def internal(key,path):
    return Evidence(key,"internal","AVAILABLE","PRESENT","NOT_CHECKED")


def meta(plan):
    return tuple(P["Metadata"](name,P["Installed"]("NOT_INSTALLED"),
                  P["Candidate"]("AVAILABLE","1.2-3"),"REVIEW_LOCAL_CANDIDATE") for name in plan.package_checks)


class DoctorPlan(unittest.TestCase):
    def render(self,rows,platform=D12,enrich=meta,inspect=internal,mode="never"):
        _,emit=M["parse_color"](["--color="+mode],{"TERM":"xterm-256color"})
        out=io.StringIO()
        err=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            rc=M["render_plan"](platform,rows,emit,planner=R["plan"],enrich=enrich,inspect_internal=inspect)
        return rc,out.getvalue(),err.getvalue()

    def test_complete_no_query(self):
        rc,out,err=self.render(fixture(),enrich=lambda p:self.fail("unexpected metadata"))
        self.assertEqual((rc,err),(0,""))
        self.assertIn("Nessuna azione proposta",out)

    def test_missing_package(self):
        rc,out,err=self.render(fixture(aide="MISSING"))
        self.assertEqual(rc,0)
        self.assertIn("CHECK_PACKAGE",out)
        self.assertIn("aide: dpkg=NOT_INSTALLED | APT locale=AVAILABLE 1.2-3",out)
        self.assertIn("REVIEW_LOCAL_CANDIDATE",out)
        self.assertNotIn("apt install",out)

    def test_alternatives(self):
        _,out,_=self.render(fixture(awk="MISSING"))
        self.assertIn("mawk:",out)
        self.assertIn("gawk:",out)
        self.assertIn("Pacchetti alternativi",out)

    def test_invalid_no_query(self):
        _,out,_=self.render(fixture(aide="INVALID"),enrich=lambda p:self.fail("unexpected metadata"))
        self.assertIn("INSPECT_RUNTIME",out)

    def test_unsupported_no_query(self):
        platform=("fedora","42","")
        _,out,_=self.render(fixture(platform,aide="MISSING"),platform,enrich=lambda p:self.fail("unexpected metadata"))
        self.assertIn("VERIFY_PLATFORM",out)
        self.assertNotIn("CHECK_PACKAGE",out)

    def test_ubuntu_exclusion(self):
        _,out,_=self.render(fixture(U22,oval="MISSING"),U22)
        self.assertIn("libopenscap8:",out)
        self.assertNotIn("debsecan:",out)

    def test_internal_private(self):
        def inspect(k,p):
            return Evidence(k,"internal","UNVERIFIED","UNVERIFIED","NOT_CHECKED")
        _,out,_=self.render(fixture(),inspect=inspect)
        self.assertIn("VERIFY_SYSGUARD_PAYLOAD",out)
        self.assertIn("privilegi adeguati",out)
        self.assertNotIn("CHECK_PACKAGE",out)

    def test_absent_scanner_no_helper(self):
        seen=[]
        def inspect(k,p):
            seen.append(k)
            return internal(k,p)
        self.render(fixture(lynis="MISSING"),inspect=inspect)
        self.assertEqual(seen,["debsecan-classifier"])

    def test_incomplete_metadata(self):
        rc,out,err=self.render(fixture(aide="MISSING"),enrich=lambda p:())
        self.assertEqual(rc,1)
        self.assertIn("non completato",err)

    def test_unknown_metadata(self):
        def enrich(p):
            return tuple(P["Metadata"](n,P["Installed"]("UNVERIFIED"),P["Candidate"]("UNVERIFIED"),"VERIFY_METADATA") for n in p.package_checks)
        rc,out,_=self.render(fixture(aide="MISSING"),enrich=enrich)
        self.assertEqual(rc,0)
        self.assertIn("dpkg=UNVERIFIED",out)
        self.assertIn("VERIFY_METADATA",out)

    def test_color_equivalence(self):
        _,plain,_=self.render(fixture(aide="MISSING"))
        _,colored,_=self.render(fixture(aide="MISSING"),mode="always")
        self.assertIn("\x1b[1;96m",colored)
        self.assertEqual(plain,re.sub(r"\x1b\[[0-9;]*m","",colored))

    def test_default_does_not_plan(self):
        f=M["diagnose"]
        with patch.dict(f.__globals__,{"PROBE":{"inventory":lambda p:fixture()},"render_plan":lambda *a:self.fail("unexpected plan")}):
            self.assertEqual(f(DATA,lambda *a:None),0)

    def test_plan_reuses_inventory_and_preserves_rc(self):
        f=M["diagnose"]
        rows=fixture(aide="MISSING")
        calls=[]
        def inv(p):
            calls.append(p)
            return rows
        def plan(p,r,e):
            self.assertIs(r,rows)
            return 0
        with patch.dict(f.__globals__,{"PROBE":{"inventory":inv},"render_plan":plan}):
            self.assertEqual(f(DATA,lambda *a:None,True),10)
        self.assertEqual(calls,[D12])

    def test_plan_hard_error(self):
        f=M["diagnose"]
        with patch.dict(f.__globals__,{"PROBE":{"inventory":lambda p:fixture()},"render_plan":lambda *a:1}):
            self.assertEqual(f(DATA,lambda *a:None,True),1)

    def test_split(self):
        self.assertEqual(M["split_plan"](["--conf-aide=legacy","--plan"]),(["--conf-aide=legacy"],True))
        with self.assertRaises(ValueError):
            M["split_plan"](["--plan","--plan"])

    def test_cli_routing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)/"usr/local"
            cli=root/"bin/sysguard-v2"
            lib=root/"lib/sysguard"
            cli.parent.mkdir(parents=True)
            lib.mkdir(parents=True)
            cli.write_bytes((ROOT/"usr/local/bin/sysguard-v2").read_bytes())
            (lib/"sysguard-config-preflight.py").write_text("import sys\nprint('CONFIG',*sys.argv[1:])\nsys.exit(2 if '--plan' in sys.argv or '--plan=x' in sys.argv else 0)\n")
            (lib/"sysguard-doctor.py").write_text("import sys\nprint('DOCTOR',*sys.argv[1:])\n")
            (lib/"sysguard-console.py").write_bytes((LIB/"sysguard-console.py").read_bytes())
            def run(*args):
                return subprocess.run(["/bin/bash",str(cli),*args],capture_output=True,text=True,timeout=10)
            for color in ("never","always"):
                r=run("--doctor","--plan","--conf-aide=legacy","--color="+color)
                self.assertEqual(r.returncode,0,r.stderr)
                self.assertIn("CONFIG --conf-aide=legacy",r.stdout)
                self.assertIn("DOCTOR --doctor --plan",r.stdout)
            self.assertEqual(run("--doctor","--plan","--plan").returncode,2)
            self.assertEqual(run("--doctor","--plan=x").returncode,2)
            self.assertEqual(run("--config-check","--plan").returncode,2)

    def test_completion(self):
        comp=ROOT/"usr/local/share/bash-completion/completions/sysguard-v2"
        def run(*words):
            r=subprocess.run(["/bin/bash","-c",'source "$1"; shift; COMP_WORDS=("$@"); COMP_CWORD=$(($#-1)); _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',"bash",str(comp),*words],capture_output=True,text=True,check=True)
            return r.stdout.splitlines()
        self.assertIn("--plan",run("sysguard-v2","--doctor","--pl"))
        self.assertNotIn("--plan",run("sysguard-v2","--config-check","--pl"))
        self.assertNotIn("--plan",run("sysguard-v2","--doctor","--plan","--pl"))


if __name__=="__main__":
    unittest.main(verbosity=2)
