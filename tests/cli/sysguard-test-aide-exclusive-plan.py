import runpy
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parents[2] / "usr/local/lib/sysguard"

A = runpy.run_path(str(LIB / "sysguard-audit-plan.py"))
C = A["CFG"]

D = runpy.run_path(str(LIB / "sysguard-audit-dependencies.py"))
P = D["P"]


def forbidden(*args, **kwargs):
    raise AssertionError("Out-of-scope operation")


class AideExclusivePlanTests(unittest.TestCase):

    def plan(self, args=(), central=None, available=True, fail=False):
        calls = []

        def reader(path, **kw):
            if central is None:
                raise FileNotFoundError()

            if isinstance(central, Exception):
                raise central

            return central

        def availability(module):
            self.assertEqual(module, "aide")
            return available

        def state(path, operation):
            calls.append((path, operation))

            if fail:
                raise ValueError("synthetic")

        p = A["plan"](
            ["--check-aide", *args],
            reader=reader,
            available=availability,
            aide_check=state,
            rkh_check=forbidden,
            lynis_check=forbidden,
        )

        return p, calls

    def collect(self, platform=("", "", ""),
                state="AVAILABLE", alt=()):
        calls = []

        def inspect(cap):
            calls.append(cap.key)

            observed = (
                state if cap.key == "aide" else "AVAILABLE"
            )

            return P["Evidence"](
                cap.key,
                cap.role,
                observed,
                "PRESENT" if observed in (
                    "AVAILABLE", "VERSION_UNKNOWN"
                ) else observed,
                "NOT_CHECKED",
            )

        result, rows = D["collect"](
            "--check-aide",
            platform,
            alternate_profiles=alt,
            inspector=inspect,
            inspect_internal=forbidden,
        )

        self.assertEqual(
            set(calls),
            {"bash", "python", "coreutils", "flock", "aide"},
        )

        self.assertEqual(len(calls), 5)
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(result.decisions), 1)
        self.assertEqual(result.decisions[0].module, "aide")
        self.assertEqual(result.decisions[0].policy, "required")
        self.assertEqual(result.correlation, "NOT_REQUESTED")

        return result

    def test_legacy(self):
        plan, calls = self.plan()

        self.assertEqual(len(plan.modules), 1)
        m = plan.modules[0]

        self.assertEqual(
            (m.module, m.mode, m.policy, m.status),
            ("aide", "legacy", "required", "LEGACY_DELEGATED"),
        )

        self.assertEqual(calls, [])

    def test_explicit_legacy(self):
        p, calls = self.plan(("--conf-aide=legacy",))

        self.assertEqual(
            (p.modules[0].origin, p.modules[0].policy),
            ("cli", "required"),
        )

        self.assertEqual(calls, [])

    def test_alternate(self):
        p, calls = self.plan(
            ("--conf-aide=/etc/aide-test.conf",)
        )

        self.assertEqual(
            calls, [("/etc/aide-test.conf", "check")]
        )

        self.assertEqual(
            p.modules[0].status,
            "ALTERNATE_METADATA_STATE_OK",
        )

    def test_central_scope(self):
        p, calls = self.plan(
            central=(
                "[aide]\nconfig=/etc/aide-test.conf\n"
                "[rkhunter]\nconfig=/etc/rkh.conf\n"
                "[lynis]\nprofile=/etc/lynis.prf\n"
            )
        )

        self.assertEqual(len(p.modules), 1)
        self.assertEqual(p.modules[0].origin, "central")

        self.assertEqual(
            calls, [("/etc/aide-test.conf", "check")]
        )

    def test_cli_precedence(self):
        p, calls = self.plan(
            ("--conf-aide=legacy",),
            central="[aide]\nconfig=/etc/aide-test.conf",
        )

        self.assertEqual(p.modules[0].mode, "legacy")
        self.assertEqual(calls, [])

    def test_scope_rejections(self):
        for arg in (
            "--conf-rkhunter=default",
            "--conf-lynis=default",
            "--allow-debian-feed-time-anomaly",
        ):
            with self.subTest(arg=arg):
                with self.assertRaises(C["UsageError"]):
                    self.plan((arg,))

    def test_untrusted_central(self):
        with self.assertRaises(A["PlanError"]):
            self.plan(central=PermissionError())

    def test_alternate_missing_binary(self):
        with self.assertRaises(A["PlanError"]):
            self.plan(
                ("--conf-aide=/etc/aide-test.conf",),
                available=False,
            )

    def test_alternate_invalid_state(self):
        with self.assertRaises(A["PlanError"]):
            self.plan(
                ("--conf-aide=/etc/aide-test.conf",),
                fail=True,
            )

    def test_dependency_scope(self):
        for platform in (
            ("", "", ""),
            ("debian", "12", "bookworm"),
            ("ubuntu", "24.04", "noble"),
        ):
            with self.subTest(platform=platform):
                result = self.collect(platform)

                self.assertEqual(result.dependency_rc, 0)
                self.assertEqual(
                    result.decisions[0].status, "ELIGIBLE"
                )

    def test_dependency_missing(self):
        result = self.collect(state="MISSING")

        self.assertEqual(result.dependency_rc, 1)
        self.assertEqual(result.decisions[0].status, "ERROR")

    def test_dependency_invalid(self):
        result = self.collect(state="INVALID")

        self.assertEqual(result.dependency_rc, 1)
        self.assertEqual(result.decisions[0].status, "ERROR")

    def test_dependency_alternate_missing(self):
        result = self.collect(
            state="MISSING", alt=("aide",)
        )

        self.assertTrue(result.global_blockers)
        self.assertEqual(result.dependency_rc, 1)

    def test_transport(self):
        config, _ = self.plan()

        observed = []

        def collect(command, platform, **kwargs):
            observed.append((command, platform))
            return self.collect(platform), ()

        dep = dict(D, collect=collect)

        result = A["operational"](
            config,
            "/lab/classifier",
            "/lab/validator",
            dependency=dep,
            read_release=forbidden,
            semantic_check=lambda plan: self.assertEqual(
                plan, config
            ),
        )

        fields = result.decode().split("\0")[:-1]

        self.assertEqual(
            observed, [("--check-aide", ("", "", ""))]
        )

        self.assertEqual(len(fields), 30)
        self.assertEqual(fields[0], "--check-aide")
        self.assertEqual(fields[14], "none")
        self.assertEqual(fields[15], "ELIGIBLE")

        self.assertEqual(
            fields[18::3], ["NOT_REQUESTED"] * 4
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
