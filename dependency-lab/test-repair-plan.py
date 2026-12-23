#!/usr/bin/python3
import pathlib
import runpy
import unittest
from dataclasses import replace

ROOT = pathlib.Path(__file__).resolve().parents[1]
P = runpy.run_path(str(ROOT / "usr/local/lib/sysguard/sysguard-repair-plan.py"))
E = runpy.run_path(str(ROOT / "usr/local/lib/sysguard/sysguard-dependency-probe.py"))
DEBIAN=("debian","12","bookworm")
TRIXIE=("debian","13","trixie")
JAMMY=("ubuntu","22.04","jammy")
NOBLE=("ubuntu","24.04","noble")
RESOLUTE=("ubuntu","26.04","resolute")


def inventory(platform=DEBIAN, changes=None, omit=()):
    changes=changes or {}
    def inspect(cap):
        state=changes.get(cap.key,"AVAILABLE")
        runtime="PRESENT" if state in ("AVAILABLE","VERSION_UNKNOWN") else state
        return E["Evidence"](cap.key,cap.role,state,runtime,"NOT_CHECKED",
                             candidates=cap.packages)
    return tuple(r for r in E["inventory"](platform,inspect) if r.key not in omit)


class Repair(unittest.TestCase):
    def make(self, platform=DEBIAN, changes=None, omit=(), extras=False):
        result=P["plan"](platform,inventory(platform,changes,omit),include_extras=extras)
        return result,{r.component:r for r in result.advice}

    def test_complete(self):
        result,_=self.make()
        self.assertEqual((result.advice,result.package_checks),((),()))

    def test_missing_optional(self):
        result,actions=self.make(changes={"aide":"MISSING"})
        self.assertEqual(actions["aide"].action,"CHECK_PACKAGE")
        self.assertEqual(result.package_checks,("aide",))

    def test_missing_core(self):
        result,actions=self.make(changes={"python":"MISSING"})
        self.assertEqual(actions["python"].role,"core")
        self.assertEqual(result.package_checks,("python3",))

    def test_missing_auxiliary(self):
        result,actions=self.make(changes={"python3-apt":"MISSING"})
        self.assertEqual(result.package_checks,("python3-apt",))
        self.assertEqual(actions["python3-apt"].action,"CHECK_PACKAGE")

    def test_invalid_no_package(self):
        result,actions=self.make(changes={"aide":"INVALID"})
        self.assertEqual(actions["aide"].action,"INSPECT_RUNTIME")
        self.assertFalse(result.package_checks)

    def test_unverified_no_package(self):
        result,actions=self.make(changes={"lynis":"UNVERIFIED"})
        self.assertEqual(actions["lynis"].action,"VERIFY_CAPABILITY")
        self.assertFalse(result.package_checks)

    def test_version_unknown(self):
        result,actions=self.make(changes={"rkhunter":"VERSION_UNKNOWN"})
        self.assertEqual(actions["rkhunter"].action,"VERIFY_METADATA")
        self.assertFalse(result.package_checks)

    def test_tls_missing(self):
        result,actions=self.make(changes={"tls-ca":"MISSING"})
        self.assertEqual(actions["tls-ca"].action,"REVIEW_TLS_TRUST")
        self.assertFalse(result.package_checks)

    def test_tls_invalid(self):
        result,actions=self.make(changes={"tls-ca":"INVALID"})
        self.assertEqual(actions["tls-ca"].action,"REVIEW_TLS_TRUST")
        self.assertFalse(result.package_checks)

    def test_jammy_oval(self):
        result,_=self.make(JAMMY,{"oval":"MISSING"})
        self.assertEqual(result.package_checks,("libopenscap8",))

    def test_other_oval(self):
        for platform in (DEBIAN,TRIXIE,NOBLE,RESOLUTE):
            with self.subTest(platform=platform):
                result,_=self.make(platform,{"oval":"MISSING"})
                self.assertEqual(result.package_checks,("openscap-scanner",))

    def test_ubuntu_exclusion(self):
        result,actions=self.make(JAMMY)
        self.assertNotIn("debsecan",actions)
        self.assertNotIn("python3-apt",actions)
        self.assertFalse(result.package_checks)

    def test_unsupported(self):
        result,actions=self.make(("other","1","x"),{"aide":"MISSING"})
        self.assertFalse(result.platform_supported)
        self.assertEqual(actions["platform"].action,"VERIFY_PLATFORM")
        self.assertFalse(result.package_checks)

    def test_unknown_debian(self):
        result,_=self.make(("debian","99","future"),{"aide":"MISSING"})
        self.assertFalse(result.package_checks)

    def test_awk_alternatives(self):
        result,actions=self.make(changes={"awk":"MISSING"})
        self.assertEqual(actions["awk"].candidate_packages,("mawk","gawk"))
        self.assertEqual(result.package_checks,("mawk","gawk"))

    def test_development_excluded(self):
        result,_=self.make(changes={"man":"MISSING","jsonschema":"MISSING"})
        self.assertFalse(result.advice)

    def test_extras_explicit(self):
        result,actions=self.make(changes={"man":"MISSING","jsonschema":"MISSING"},extras=True)
        self.assertEqual(actions["man"].role,"documentation")
        self.assertEqual(actions["jsonschema"].role,"development")
        self.assertEqual(result.package_checks,("man-db","python3-jsonschema"))

    def test_internal(self):
        row=E["Evidence"]("lynis-validator","internal","UNVERIFIED","UNVERIFIED","NOT_CHECKED")
        result=P["plan"](DEBIAN,inventory()+(row,))
        self.assertEqual(result.advice[0].action,"VERIFY_SYSGUARD_PAYLOAD")
        self.assertFalse(result.package_checks)

    def test_omitted_evidence(self):
        result,actions=self.make(omit=("aide",))
        self.assertEqual(actions["aide"].state,"UNVERIFIED")
        self.assertFalse(result.package_checks)

    def test_evidence_not_applicable_in_scope(self):
        rows=tuple(replace(r,state="NOT_APPLICABLE",runtime="NOT_CHECKED") if r.key=="aide" else r for r in inventory())
        result=P["plan"](DEBIAN,rows)
        self.assertEqual(result.advice[0].state,"UNVERIFIED")

    def test_conflicting_state(self):
        rows=tuple(replace(r,state="MISSING",runtime="PRESENT") if r.key=="aide" else r for r in inventory())
        result=P["plan"](DEBIAN,rows)
        self.assertEqual(result.advice[0].state,"UNVERIFIED")
        self.assertFalse(result.package_checks)

    def test_untrusted_package_hint(self):
        rows=tuple(replace(r,state="MISSING",runtime="MISSING",candidates=("--evil","unrelated")) if r.key=="aide" else r for r in inventory())
        self.assertEqual(P["plan"](DEBIAN,rows).package_checks,("aide",))

    def test_duplicate(self):
        rows=inventory()
        with self.assertRaises(ValueError):
            P["plan"](DEBIAN,rows+(rows[0],))

    def test_unknown_key(self):
        row=E["Evidence"]("unknown","module","MISSING","MISSING","NOT_CHECKED")
        with self.assertRaises(ValueError):
            P["plan"](DEBIAN,inventory()+(row,))

    def test_role_mismatch(self):
        rows=tuple(replace(r,role="core") if r.key=="lynis" else r for r in inventory())
        with self.assertRaises(ValueError):
            P["plan"](DEBIAN,rows)

    def test_state_invalid(self):
        rows=tuple(replace(r,state="OK") if r.key=="lynis" else r for r in inventory())
        with self.assertRaises(ValueError):
            P["plan"](DEBIAN,rows)


if __name__=="__main__":
    unittest.main(verbosity=2)
