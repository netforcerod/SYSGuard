#!/usr/bin/python3
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

LIB = Path(__file__).resolve().parents[1] / "usr/local/lib/sysguard"
A = runpy.run_path(str(LIB / "sysguard-audit-dependencies.py"))
P = A["P"]
DEBIAN = ("debian", "12", "bookworm")
UBUNTU = ("ubuntu", "22.04", "jammy")


class Collection(unittest.TestCase):
    def collect(self, command, platform=DEBIAN, *, alt=(), states=None, paths=None):
        states = states or {}
        self.calls = []
        self.internal = []
        def row(key, role):
            state = states.get(key, "AVAILABLE")
            return P["Evidence"](key, role, state,
                                 "PRESENT" if state == "AVAILABLE" else state, "NOT_CHECKED")
        def inspect(cap):
            self.calls.append(cap.key)
            return row(cap.key, cap.role)
        def helper(key, path):
            self.internal.append((key, path))
            return row(key, "internal")
        result, rows = A["collect"](command, platform, alternate_profiles=alt,
                                    internal_paths=paths, inspector=inspect,
                                    inspect_internal=helper)
        self.assertEqual(len(self.calls), len(set(self.calls)))
        self.assertEqual(len(rows), len({r.key for r in rows}))
        return result

    def test_offline_scope(self):
        plan = self.collect("--offline")
        self.assertEqual(set(self.calls), set("bash python coreutils flock aide rkhunter lynis grep awk".split()))
        self.assertEqual([x[0] for x in self.internal], ["lynis-validator"])
        self.assertEqual(plan.dependency_rc, 0)

    def test_single_lynis(self):
        self.collect("--lynis")
        self.assertEqual(set(self.calls), set("bash python coreutils flock lynis awk".split()))

    def test_aide_init(self):
        self.collect("--init")
        self.assertNotIn("sed", self.calls)
        self.assertFalse(self.internal)

    def test_aide_compare_legacy(self):
        self.collect("--compare")
        self.assertIn("sed", self.calls)

    def test_aide_compare_profile(self):
        self.collect("--compare", alt=("aide",))
        self.assertNotIn("sed", self.calls)

    def test_propupd(self):
        self.collect("--rkhunter-propupd")
        self.assertNotIn("grep", self.calls)
        self.assertNotIn("awk", self.calls)

    def test_absence_avoids_auxiliary(self):
        plan = self.collect("--lynis", states={"lynis": "MISSING"})
        self.assertNotIn("awk", self.calls)
        self.assertFalse(self.internal)
        self.assertEqual(plan.dependency_rc, 1)

    def test_debian_auto(self):
        self.collect("--vulnerabilities")
        self.assertIn("debsecan", self.calls)
        self.assertIn("python3-apt", self.calls)
        self.assertIn("tls-ca", self.calls)
        self.assertNotIn("oval", self.calls)

    def test_debian_absent(self):
        plan = self.collect("--vulnerabilities", states={"debsecan": "MISSING"})
        self.assertIn("oval", self.calls)
        self.assertNotIn("python3-apt", self.calls)
        self.assertFalse(self.internal)
        self.assertEqual(plan.dependency_rc, 0)

    def test_debian_invalid_no_fallback(self):
        plan = self.collect("--vulnerabilities", states={"debsecan": "INVALID"})
        self.assertNotIn("oval", self.calls)
        self.assertEqual(plan.dependency_rc, 1)

    def test_debian_unverified_no_fallback(self):
        plan = self.collect("--vulnerabilities", states={"debsecan": "UNVERIFIED"})
        self.assertNotIn("oval", self.calls)
        self.assertEqual(plan.dependency_rc, 1)

    def test_debian_all(self):
        plan = self.collect("--vulnerabilities-all")
        self.assertIn("oval", self.calls)
        self.assertIn("debsecan", self.calls)
        self.assertEqual(self.calls.count("tls-ca"), 1)
        self.assertEqual(plan.correlation, "ELIGIBLE_IF_RESULTS")

    def test_ubuntu(self):
        self.collect("--check", UBUNTU)
        self.assertIn("oval", self.calls)
        self.assertNotIn("debsecan", self.calls)
        self.assertNotIn("python3-apt", self.calls)

    def test_ubuntu_explicit_debsecan(self):
        plan = self.collect("--debsecan", UBUNTU)
        self.assertNotIn("debsecan", self.calls)
        self.assertEqual(plan.dependency_rc, 1)

    def test_unsupported(self):
        self.collect("--check", ("other", "1", "x"))
        self.assertNotIn("oval", self.calls)
        self.assertNotIn("debsecan", self.calls)

    def test_internal_paths(self):
        paths = {"lynis-validator": "/staging/validator", "debsecan-classifier": "/staging/classifier"}
        self.collect("--check", paths=paths)
        self.assertEqual(dict(self.internal), paths)

    def test_bad_path_inventory(self):
        with self.assertRaises(ValueError):
            self.collect("--check", paths={"lynis-validator": "/x"})

    def test_internal_error(self):
        plan = self.collect("--check", states={"lynis-validator": "MISSING"})
        self.assertEqual(plan.dependency_rc, 1)
        self.assertEqual(next(d.status for d in plan.decisions if d.module == "aide"), "ELIGIBLE")

    def test_internal_explicit_global(self):
        plan = self.collect("--check", alt=("lynis",), states={"lynis-validator": "MISSING"})
        self.assertTrue(plan.global_blockers)

    def test_no_metadata_queries(self):
        def forbidden(*args):
            self.fail("unexpected metadata query")
        cap = P["D"]["SCANNERS"]["lynis"]
        result = P["inspect"](cap, probe=lambda p: "PRESENT", run=forbidden,
                              ownership=forbidden, metadata=False)
        self.assertEqual((result.state, result.runtime, result.metadata),
                         ("AVAILABLE", "PRESENT", "NOT_CHECKED"))

    def test_python_runtime_probe_retained(self):
        calls = []
        from types import SimpleNamespace
        def run(args):
            calls.append(args)
            return SimpleNamespace(returncode=4)
        result = P["inspect"](P["D"]["APT_PYTHON"], run=run, metadata=False)
        self.assertEqual(result.state, "INVALID")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][:4], ["/usr/bin/python3", "-I", "-B", "-c"])

    def test_internal_distinct_access(self):
        def no(*args):
            self.fail("incorrect access probe")
        r = A["internal_evidence"]("lynis-validator", "/x", executable=no, readable=lambda p: "PRESENT")
        self.assertEqual(r.state, "AVAILABLE")
        r = A["internal_evidence"]("debsecan-classifier", "/x", executable=lambda p: "INVALID", readable=no)
        self.assertEqual(r.state, "INVALID")

    def test_readable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "validator"
            path.write_text("test")
            path.chmod(0o600)
            self.assertEqual(A["readable_state"](path), "PRESENT")

    def test_regular_private_validator_access_denied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "validator"
            path.write_text("test")
            path.chmod(0o600)
            # Exercise both privilege contexts without sudo or depending
            # on whether the test runner itself is root.
            with patch.object(os, "access", return_value=False):
                self.assertEqual(A["readable_state"](path), "UNVERIFIED")
            with patch.object(os, "access", return_value=True):
                self.assertEqual(A["readable_state"](path), "PRESENT")

    def test_unverified_validator_no_scan_eligibility(self):
        plan = self.collect("--offline", states={"lynis-validator": "UNVERIFIED"})
        lynis = next(d for d in plan.decisions if d.module == "lynis")
        self.assertEqual((lynis.status, lynis.blockers),
                         ("ERROR", ("lynis-validator:UNVERIFIED",)))
        self.assertFalse(plan.global_blockers)
        self.assertEqual(plan.dependency_rc, 1)

    def test_readable_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(A["readable_state"](tmp), "INVALID")

    def test_missing_and_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "validator"
            self.assertEqual(A["readable_state"](path), "MISSING")
            path.symlink_to(Path(tmp) / "target")
            self.assertEqual(A["readable_state"](path), "INVALID")

    def test_reject_invalid_command_before_probe(self):
        with self.assertRaises(ValueError):
            self.collect("--bad")
        self.assertFalse(self.calls)


if __name__ == "__main__":
    unittest.main(verbosity=2)
