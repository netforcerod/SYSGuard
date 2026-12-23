"""Synthetic A1 tests; no host/package/scanner probes."""
import runpy
import unittest
from pathlib import Path

D=runpy.run_path(str(Path(__file__).resolve().parents[1]/"usr/local/lib/sysguard"/"sysguard-dependencies.py"))
select=D["select"]
deps=D["module_dependencies"]
disposition=D["missing_disposition"]
D12=("debian","12","bookworm")
D13=("debian","13","trixie")
U22=("ubuntu","22.04","jammy")
U24=("ubuntu","24.04","noble")
U26=("ubuntu","26.04","resolute")
UNKNOWN=("debian","99","future")


class Contract(unittest.TestCase):
    def rows(self, *args, **kwargs):
        return [(s.module,s.policy,s.applicable) for s in select(*args,**kwargs)]

    def test_platform_matrix(self):
        self.assertEqual(set(D["TARGETS"]),{D12,D13,U22,U24,U26})

    def test_offline(self):
        for p in (D12,D13,U22,U24,U26,UNKNOWN):
            self.assertEqual(self.rows("--offline",p),
                             [(m,"optional",True) for m in D["OFFLINE"]])

    def test_alternate_required(self):
        self.assertEqual(self.rows("--offline",D12,alternate_profiles=("aide",))[0],
                         ("aide","required",True))

    def test_aide_operations(self):
        for op in D["AIDE_OPS"]:
            self.assertEqual(self.rows(op,D12),[("aide","required",True)])

    def test_single(self):
        for cmd,m in D["SINGLE"].items():
            self.assertEqual(self.rows(cmd,U22),[(m,"required",True)])

    def test_auto_debian(self):
        for p in (D12,D13):
            self.assertEqual(self.rows("--vulnerabilities",p,debsecan_present=True),
                             [("debsecan","required",True)])

    def test_auto_debian_absent(self):
        for p in (D12,D13):
            self.assertEqual(self.rows("--vulnerabilities",p,debsecan_present=False),
                             [("oval","required",True)])

    def test_auto_presence_unknown(self):
        with self.assertRaises(ValueError):
            select("--check",D12)

    def test_auto_ubuntu(self):
        for p in (U22,U24,U26):
            for present in (True,False,None):
                self.assertEqual(self.rows("--vulnerabilities",p,debsecan_present=present),
                                 [("oval","required",True)])

    def test_all_debian(self):
        for p in (D12,D13):
            self.assertEqual(self.rows("--vulnerabilities-all",p),
                             [("debsecan","required",True),("oval","required",True)])

    def test_all_ubuntu(self):
        for p in (U22,U24,U26):
            self.assertEqual(self.rows("--vulnerabilities-all",p),[("oval","required",True)])

    def test_check_optional(self):
        self.assertEqual(self.rows("--check",D12,debsecan_present=True)[-1],
                         ("debsecan","optional",True))

    def test_explicit_debsecan_ubuntu(self):
        self.assertEqual(self.rows("--debsecan",U24),[("debsecan","required",False)])

    def test_explicit_oval(self):
        for p in D["TARGETS"]:
            self.assertEqual(self.rows("--oval",p),[("oval","required",True)])

    def test_unknown_platform(self):
        self.assertEqual(self.rows("--vulnerabilities-all",UNKNOWN),
                         [("vulnerabilities","required",False)])
        self.assertEqual(self.rows("--check",UNKNOWN)[-1],("vulnerabilities","optional",False))

    def test_unknown_command(self):
        with self.assertRaises(ValueError):
            select("--repair",D12)

    def test_unknown_profile(self):
        with self.assertRaises(ValueError):
            select("--offline",D12,alternate_profiles=("unknown",))

    def test_outside_profile(self):
        for cmd in ("--oval","--lynis"):
            with self.assertRaises(ValueError):
                select(cmd,U24,alternate_profiles=("aide",))

    def test_oval_packages(self):
        for p in D["TARGETS"]:
            self.assertEqual(deps("oval",p)[0].packages,
                             ("libopenscap8",) if p==U22 else ("openscap-scanner",))

    def test_debsecan_requires_apt_import(self):
        self.assertIn("import apt",{probe for c in deps("debsecan",D12) for probe in c.probes})

    def test_offline_no_network(self):
        for m in D["OFFLINE"]:
            self.assertNotIn("tls-ca",{c.key for c in deps(m,D12)})

    def test_online_network(self):
        for m in ("oval","debsecan"):
            self.assertIn("tls-ca",{c.key for c in deps(m,D12)})

    def test_unsupported_dependencies(self):
        for m,p in (("debsecan",U22),("oval",UNKNOWN),("foo",D12)):
            with self.assertRaises(ValueError):
                deps(m,p)

    def test_core_separate_from_optional(self):
        self.assertEqual({c.key for c in D["CORE"]},{"bash","python","coreutils","flock"})
        self.assertNotIn("python3-apt",{c.key for c in D["CORE"]})
        self.assertEqual({c.role for c in D["MANAGEMENT"]},{"management"})
        self.assertEqual({c.role for c in D["EXTRAS"]},{"documentation","development"})

    def test_missing_optional(self):
        self.assertEqual(disposition("optional","MISSING"),"SKIPPED")

    def test_missing_required(self):
        self.assertEqual(disposition("required","MISSING"),"ERROR")

    def test_invalid_is_error(self):
        for policy in ("required","optional"):
            self.assertEqual(disposition(policy,"INVALID"),"ERROR")

    def test_available_not_audit_ok(self):
        self.assertEqual(disposition("required","AVAILABLE"),"ELIGIBLE")

    def test_unverified_not_eligible(self):
        for s in ("UNVERIFIED","VERSION_UNKNOWN"):
            self.assertEqual(disposition("optional",s),"REVIEW")

    def test_nonapplicable(self):
        self.assertEqual(disposition("optional","NOT_APPLICABLE"),"SKIPPED")
        self.assertEqual(disposition("required","NOT_APPLICABLE"),"ERROR")

    def test_invalid_state_policy(self):
        for p,s in (("other","MISSING"),("optional","OK")):
            with self.assertRaises(ValueError):
                disposition(p,s)


if __name__=="__main__":
    unittest.main(verbosity=2)
