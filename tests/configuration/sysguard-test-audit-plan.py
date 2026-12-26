from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-audit-plan.py"))
Error=M["PlanError"]
Usage=M["CFG"]["UsageError"]

class PlanTests(unittest.TestCase):
    def make(self,args,central=None,missing=(),fail=None):
        trace=[]
        def reader(path,**kw):
            trace.append(("central",path))
            if isinstance(central,Exception): raise central
            if central is None: raise FileNotFoundError()
            return central
        def available(module):
            trace.append(("binary",module))
            return module not in missing
        def record(module,*args):
            trace.append((module,*args))
            if module==fail: raise ValueError("private secret")
        plan=M["plan"](args,reader=reader,available=available,
                      aide_check=lambda *a:record("aide",*a),
                      rkh_check=lambda *a:record("rkhunter",*a),
                      lynis_check=lambda *a:record("lynis",*a))
        return plan,trace

    def test_defaults(self):
        plan,trace=self.make(["--check"])
        self.assertEqual([x.status for x in plan.modules],["LEGACY_DELEGATED","NATIVE_DELEGATED","NATIVE_DELEGATED"])
        self.assertTrue(all(x.policy=="optional" for x in plan.modules))
        self.assertEqual(len(trace),1)

    def test_explicit_defaults_preserve_optional(self):
        plan,_=self.make(["--offline","--conf-aide=legacy","--conf-rkhunter=default"])
        self.assertTrue(all(x.policy=="optional" for x in plan.modules))

    def test_alternate_required_and_scope(self):
        plan,trace=self.make(["--offline","--conf-rkhunter=/etc/other.conf"],"[lynis]\nprofile=/etc/custom.prf")
        self.assertEqual([x.policy for x in plan.modules],["optional","required","required"])
        self.assertIn(("rkhunter","/etc/other.conf"),trace)
        self.assertIn(("lynis","/etc/custom.prf"),trace)

    def test_aide_commands(self):
        for command,op in M["AIDE_COMMAND"].items():
            with self.subTest(command=command):
                _,trace=self.make([command,"--conf-aide=/etc/test.conf"])
                self.assertIn(("aide","/etc/test.conf",op),trace)

    def test_vuln_bypass(self):
        for command in ("--oval","--vulnerabilities-all","--vulnerabilities","--debsecan"):
            with self.subTest(command=command):
                plan,trace=self.make([command],PermissionError())
                self.assertEqual(plan.modules,())
                self.assertEqual(trace,[])
                self.assertEqual(plan.central,"not_applicable")

    def test_feed_flag(self):
        p,t=self.make(["--oval","--allow-debian-feed-time-anomaly"])
        self.assertTrue(p.feed_compat)
        self.assertFalse(t)
        with self.assertRaises(Usage):
            self.make(["--check","--allow-debian-feed-time-anomaly"])

    def test_unreadable_central(self):
        for error in (PermissionError(),OSError(),M["IO"]["TrustError"]()):
            with self.assertRaises(Error): self.make(["--check"],error)

    def test_bad_ini(self):
        with self.assertRaises(Error): self.make(["--lynis"],"[unknown]")

    def test_cli_precedence(self):
        p,t=self.make(["--lynis","--conf-lynis=default"],"[lynis]\nprofile=/etc/alternate.prf")
        self.assertEqual(p.modules[0].origin,"cli")
        self.assertEqual(p.modules[0].status,"NATIVE_DELEGATED")
        self.assertEqual(len(t),1)

    def test_missing_alternate(self):
        for mod in ("aide","rkhunter","lynis"):
            with self.subTest(mod=mod),self.assertRaises(Error):
                self.make(["--check","--conf-"+mod+"=/etc/test.conf"],missing=(mod,))

    def test_adapter_error_sanitized(self):
        for mod in ("aide","rkhunter","lynis"):
            with self.subTest(mod=mod),self.assertRaises(Error) as captured:
                self.make(["--check","--conf-"+mod+"=/etc/test.conf"],fail=mod)
            self.assertNotIn("private secret",str(captured.exception))

    def test_single_native_required(self):
        for command in ("--init","--rkhunter","--lynis"):
            p,_=self.make([command])
            self.assertEqual(p.modules[0].policy,"required")

    def test_irrelevant_overrides(self):
        for args in (["--lynis","--conf-aide=legacy"],["--debsecan","--conf-lynis=default"],["--doctor"],["--help"]):
            with self.assertRaises(Usage): self.make(args)

    def test_aide_state_matrix(self):
        for op,base,cand,ok in (("init",None,None,True),("init","b",None,False),
            ("check",None,None,False),("check","b","c",True),("update","b",None,True),
            ("update","b","c",False),("compare","b","c",True),("compare",None,"c",False),
            ("promote",None,"c",True),("promote","b",None,False)):
            class Fake:
                def __init__(self,path): pass
                def state(self): return None,base,cand
            with self.subTest(op=op,base=base,cand=cand),patch.dict(M["AIDE"],{"ProfileStore":Fake}):
                if ok: M["aide_state"]("/etc/test.conf",op)
                else:
                    with self.assertRaises(Error): M["aide_state"]("/etc/test.conf",op)

if __name__=="__main__":
    unittest.main(verbosity=2)
