#!/usr/bin/python3
"""Offline contract tests for the hardening audit scope."""
from pathlib import Path
import runpy
import unittest

LIB = Path(__file__).resolve().parents[2] / "usr/local/lib/sysguard"

CFG = runpy.run_path(str(LIB / "sysguard-config.py"))
AP = runpy.run_path(str(LIB / "sysguard-audit-plan.py"))
D = runpy.run_path(str(LIB / "sysguard-dependencies.py"))
A = runpy.run_path(str(LIB / "sysguard-audit-dependencies.py"))

CMD = "--check-hardening"
MODULES = ("rkhunter", "lynis")


def forbidden(*args, **kwargs):
    raise AssertionError("Out-of-scope operation")


def absent(*args, **kwargs):
    raise FileNotFoundError


def evidence(key, role, state="AVAILABLE"):
    runtime = "PRESENT" if state == "AVAILABLE" else state
    return A["P"]["Evidence"](
        key, role, state, runtime, "NOT_CHECKED", (),
        reason="synthetic fixture",
    )


class HardeningPlan(unittest.TestCase):

    def plan(self, args=(CMD,), **overrides):
        options = dict(
            reader=absent,
            available=lambda _: True,
            aide_check=forbidden,
            rkh_check=lambda _: None,
            lynis_check=lambda _: None,
        )
        options.update(overrides)
        return AP["plan"](args, **options)

    def collect(self, missing=()):
        return A["collect"](
            CMD, ("", "", ""),
            inspector=lambda cap: evidence(
                cap.key, cap.role,
                "MISSING" if cap.key in missing else "AVAILABLE"
            ),
            inspect_internal=lambda key, path: evidence(key, "internal"),
        )

    def test_native_scope(self):
        inv = CFG["parse_cli"]([CMD])
        modules = CFG["resolve"](inv, "absent")
        self.assertEqual(tuple(m.module for m in modules), MODULES)

    def test_config_precedence(self):
        inv = CFG["parse_cli"]([CMD, "--conf-lynis=default"])
        text = (
            "[aide]\nconfig=/etc/aide/test.conf\n"
            "[rkhunter]\nconfig=/etc/rkhunter/test.conf\n"
            "[lynis]\nprofile=/etc/lynis/test.prf\n"
        )
        rows = CFG["resolve"](inv, "available", text)
        self.assertEqual(tuple(m.module for m in rows), MODULES)
        self.assertEqual(rows[0].origin, "central")
        self.assertEqual(rows[0].mode, "path")
        self.assertEqual(rows[1].origin, "cli")
        self.assertEqual(rows[1].mode, "native")

    def test_conflicting_options(self):
        for args in (
            ["--conf-aide=legacy"],
            ["--allow-debian-feed-time-anomaly"],
            ["--conf-lynis=default", "--conf-lynis=default"],
        ):
            with self.subTest(args=args):
                with self.assertRaises(CFG["UsageError"]):
                    CFG["parse_cli"]([CMD, *args])

    def test_default_optional(self):
        plan = self.plan()
        self.assertEqual(tuple(m.module for m in plan.modules), MODULES)
        self.assertTrue(all(m.policy == "optional" for m in plan.modules))
        self.assertTrue(all(m.mode == "native" for m in plan.modules))

    def test_explicit_profile_required(self):
        plan = self.plan(
            (CMD, "--conf-rkhunter=/etc/rkhunter/test.conf")
        )
        self.assertEqual(plan.modules[0].policy, "required")
        self.assertEqual(plan.modules[1].policy, "optional")

    def test_missing_explicit_profile_backend(self):
        with self.assertRaises(AP["PlanError"]):
            self.plan(
                (CMD, "--conf-lynis=/etc/lynis/test.prf"),
                available=lambda _: False,
            )

    def test_dependency_selection(self):
        for platform in (
            ("debian", "12", "bookworm"),
            ("ubuntu", "24.04", "noble"),
            ("unknown", "", ""),
        ):
            result = D["select"](CMD, platform)
            self.assertEqual(tuple(m.module for m in result), MODULES)
            self.assertTrue(all(m.applicable for m in result))
            self.assertTrue(all(m.policy == "optional" for m in result))

    def test_alternate_outside_scope(self):
        with self.assertRaises(ValueError):
            D["select"](CMD, ("", "", ""), alternate_profiles=("aide",))

    def test_dependency_collection_scope(self):
        result, rows = self.collect()
        keys = {row.key for row in rows}
        expected = {cap.key for cap in D["CORE"]} | {
            "rkhunter", "lynis", "grep", "awk", "lynis-validator"
        }
        self.assertEqual(keys, expected)
        self.assertFalse(result.global_blockers)
        decisions = {d.module: d.status for d in result.decisions}
        self.assertEqual(decisions, dict.fromkeys(MODULES, "ELIGIBLE"))

    def test_missing_optional_backend(self):
        result, rows = self.collect(("rkhunter",))
        decisions = {d.module: d.status for d in result.decisions}
        self.assertEqual(decisions["rkhunter"], "SKIPPED")
        self.assertEqual(decisions["lynis"], "ELIGIBLE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
