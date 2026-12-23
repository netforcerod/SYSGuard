#!/usr/bin/python3
import pathlib
import runpy
import unittest
from types import SimpleNamespace

P = runpy.run_path(str(pathlib.Path(__file__).resolve().parents[1] / "usr/local/lib/sysguard/sysguard-dependency-plan.py"))
DEBIAN = ("debian", "12", "bookworm")
UBUNTU = ("ubuntu", "22.04", "jammy")
KEYS = ("bash python coreutils flock aide sed rkhunter grep awk lynis "
        "lynis-validator debsecan debsecan-classifier python3-apt oval tls-ca "
        "dpkg apt man jsonschema").split()


def evidence(key, state="AVAILABLE", runtime=None):
    if runtime is None:
        runtime = "PRESENT" if state in ("AVAILABLE", "VERSION_UNKNOWN") else state
    return SimpleNamespace(key=key, state=state, runtime=runtime)


class Planning(unittest.TestCase):
    def make(self, command="--check", platform=DEBIAN, alt=(), omit=(), **changes):
        rows = [evidence(k, changes.get(k, "AVAILABLE")) for k in KEYS if k not in omit]
        return P["plan"](command, platform, rows, alternate_profiles=alt)

    def check(self, p, module, status):
        d = next(d for d in p.decisions if d.module == module)
        self.assertEqual(d.status, status)
        return d

    def test_available(self):
        p = self.make()
        self.assertEqual(p.dependency_rc, 0)
        self.assertTrue(all(d.status == "ELIGIBLE" for d in p.decisions))

    def test_optional_absent(self):
        p = self.make(aide="MISSING")
        self.check(p, "aide", "SKIPPED")
        self.assertEqual(p.dependency_rc, 10)
        self.check(p, "lynis", "ELIGIBLE")

    def test_explicit_absent(self):
        p = self.make("--lynis", lynis="MISSING")
        self.check(p, "lynis", "ERROR")
        self.assertEqual(p.dependency_rc, 1)

    def test_optional_invalid(self):
        self.check(self.make(aide="INVALID"), "aide", "ERROR")

    def test_optional_unverified(self):
        self.check(self.make(aide="UNVERIFIED"), "aide", "ERROR")

    def test_missing_evidence(self):
        self.check(self.make(omit=("aide",)), "aide", "ERROR")

    def test_missing_auxiliary(self):
        p = self.make(awk="MISSING")
        self.check(p, "lynis", "ERROR")
        self.check(p, "rkhunter", "ERROR")
        self.check(p, "debsecan", "ERROR")
        self.check(p, "aide", "ELIGIBLE")
        self.assertEqual(p.dependency_rc, 1)

    def test_absence_dominates_auxiliary(self):
        self.check(self.make(lynis="MISSING", awk="MISSING"), "lynis", "SKIPPED")

    def test_metadata_advisory(self):
        p = self.make(aide="VERSION_UNKNOWN", bash="VERSION_UNKNOWN")
        self.assertEqual(p.dependency_rc, 0)
        self.assertIn("bash:VERSION_UNKNOWN", p.advisories)
        self.assertIn("aide:VERSION_UNKNOWN", self.check(p, "aide", "ELIGIBLE").advisories)

    def test_core_absence(self):
        p = self.make(python="MISSING")
        self.assertEqual(p.dependency_rc, 1)
        self.assertIn("python:MISSING", p.global_blockers)
        self.assertTrue(all(d.status == "NOT_RUN" for d in p.decisions))

    def test_core_invalid(self):
        self.assertEqual(self.make(flock="INVALID").dependency_rc, 1)

    def test_core_unverified(self):
        self.assertEqual(self.make(omit=("bash",)).dependency_rc, 1)

    def test_alternate_required(self):
        p = self.make(alt=("aide",), aide="MISSING")
        self.check(p, "aide", "ERROR")
        self.check(p, "lynis", "NOT_RUN")

    def test_alternate_auxiliary(self):
        p = self.make(alt=("lynis",), awk="MISSING")
        self.assertTrue(p.global_blockers)
        self.check(p, "aide", "NOT_RUN")

    def test_debian_fallback(self):
        p = self.make(debsecan="MISSING")
        self.check(p, "oval", "ELIGIBLE")
        self.assertNotIn("debsecan", [d.module for d in p.decisions])

    def test_no_fallback_invalid(self):
        p = self.make(debsecan="INVALID")
        self.check(p, "debsecan", "ERROR")
        self.assertNotIn("oval", [d.module for d in p.decisions])

    def test_no_fallback_unverified(self):
        self.check(self.make(omit=("debsecan",)), "debsecan", "ERROR")

    def test_no_fallback_auxiliary(self):
        self.check(self.make(**{"python3-apt": "INVALID"}), "debsecan", "ERROR")

    def test_ubuntu(self):
        p = self.make(platform=UBUNTU, **{"python3-apt": "MISSING"})
        self.check(p, "oval", "ELIGIBLE")
        self.assertEqual(p.dependency_rc, 0)

    def test_ubuntu_explicit_debsecan(self):
        self.check(self.make("--debsecan", UBUNTU), "debsecan", "ERROR")

    def test_unknown_platform_optional(self):
        p = self.make(platform=("other", "1", "x"))
        self.check(p, "vulnerabilities", "SKIPPED")
        self.check(p, "aide", "ELIGIBLE")

    def test_unknown_platform_explicit(self):
        self.check(self.make("--oval", ("other", "1", "x")), "oval", "ERROR")

    def test_all_debian(self):
        self.assertEqual(self.make("--vulnerabilities-all").correlation, "ELIGIBLE_IF_RESULTS")

    def test_all_partial(self):
        p = self.make("--vulnerabilities-all", debsecan="MISSING")
        self.check(p, "debsecan", "ERROR")
        self.check(p, "oval", "ELIGIBLE")
        self.assertEqual(p.correlation, "NOT_RUN")

    def test_all_global(self):
        self.assertEqual(self.make("--vulnerabilities-all", bash="MISSING").correlation, "NOT_RUN")

    def test_all_ubuntu(self):
        self.assertEqual(self.make("--vulnerabilities-all", UBUNTU).correlation, "NOT_REQUESTED")

    def test_tls_advisory(self):
        p = self.make("--oval", **{"tls-ca": "INVALID"})
        self.assertEqual(p.dependency_rc, 0)
        self.assertIn("tls-ca:INVALID", self.check(p, "oval", "ELIGIBLE").advisories)

    def test_offline_ignores_network_management_extras(self):
        p = self.make("--offline", **dict.fromkeys(("tls-ca", "apt", "dpkg", "man", "jsonschema", "oval"), "MISSING"))
        self.assertEqual(p.dependency_rc, 0)

    def test_sed_only_legacy_compare(self):
        self.check(self.make("--compare", sed="MISSING"), "aide", "ERROR")
        self.check(self.make("--compare", alt=("aide",), sed="MISSING"), "aide", "ELIGIBLE")
        self.check(self.make("--offline", sed="MISSING"), "aide", "ELIGIBLE")

    def test_propupd_no_parser(self):
        self.check(self.make("--rkhunter-propupd", grep="MISSING", awk="MISSING"), "rkhunter", "ELIGIBLE")

    def test_internal_classifier(self):
        self.check(self.make(**{"debsecan-classifier": "MISSING"}), "debsecan", "ERROR")

    def test_internal_validator(self):
        self.check(self.make(**{"lynis-validator": "MISSING"}), "lynis", "ERROR")

    def test_duplicates(self):
        with self.assertRaises(ValueError):
            P["plan"]("--offline", DEBIAN, [evidence("bash"), evidence("bash")])

    def test_inconsistent_evidence(self):
        self.assertEqual(P["evidence_state"]({"aide": evidence("aide", "AVAILABLE", "INVALID")}, "aide"), "UNVERIFIED")

    def test_all_optional_missing(self):
        p = self.make("--offline", aide="MISSING", lynis="MISSING", rkhunter="MISSING")
        self.assertEqual(p.dependency_rc, 10)
        self.assertTrue(all(d.status == "SKIPPED" for d in p.decisions))

    def test_unknown_command(self):
        with self.assertRaises(ValueError):
            self.make("--unknown")

if __name__ == "__main__":
    unittest.main(verbosity=2)
