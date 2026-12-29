"""CLI alias regression with a hard synthetic pre-root barrier."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "usr/local/bin/sysguard-v2"
LIB = ROOT / "usr/local/lib/sysguard"

STUBS = r'''
trace() {
    printf 'TRACE'
    printf ' <%s>' "$@"
    printf '\n'
}

python_helper() {
    trace helper "$@"

    case "$1" in
        sysguard-audit-plan.py)
            [[ "$2" == --validate ]] || exit 91
            /usr/bin/python3 -I -B \
                "$SG_TEST_LIB/sysguard-audit-plan.py" "${@:2}"
            ;;
        sysguard-report-publish-cli.py)
            case "$2" in
                validate|validate-operator) return 0 ;;
                *) exit 91 ;;
            esac
            ;;
        sysguard-aide-inventory.py|sysguard-console.py)
            return 0
            ;;
        *) exit 91 ;;
    esac
}

require_root() {
    trace root "$REPORT_REQUESTED" "$REPORT_DEST" \
        "$REPORT_FORMAT" "$REPORT_AS" "$COLOR_STDOUT"
    exit 77
}

config_preflight() { trace config "$@"; return 0; }
platform_diagnostics() { trace platform "$@"; return 0; }

acquire_lock() { exit 91; }
init_log() { exit 91; }
module_dispatch() { exit 91; }
'''


class NormalizerTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

        text = CLI.read_text(encoding="utf-8")
        anchor = '\nmain "$@"\n'

        self.assertEqual(text.count(anchor), 1)
        self.assertFalse(text.split(anchor)[1].strip())

        self.harness = self.work / "harness.sh"

        self.harness.write_text(
            text.replace(anchor, "\n" + STUBS + anchor, 1)
        )

        self.env = {
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "TERM": "dumb",
            "HOME": str(self.work),
            "SG_TEST_LIB": str(LIB),
        }

    def invoke(self, *args, script=None):
        p = subprocess.run(
            [
                "/bin/bash", "--noprofile", "--norc",
                str(script or self.harness), *args,
            ],
            cwd=self.work,
            env=self.env,
            capture_output=True,
            timeout=15,
        )

        self.assertNotEqual(p.returncode, 91)
        return p

    def equivalent(self, new, old, rc, trace):
        a = self.invoke(*new)
        b = self.invoke(*old)

        self.assertEqual(
            (a.returncode, a.stdout, a.stderr),
            (b.returncode, b.stdout, b.stderr),
        )

        self.assertEqual(a.returncode, rc, a.stderr)
        self.assertIn(trace.encode(), a.stdout)

        if rc != 77:
            self.assertNotIn(b"TRACE <root>", a.stdout)

        return a

    def reject(self, *args):
        p = self.invoke(*args)

        self.assertEqual(p.returncode, 2, (args, p))
        self.assertNotIn(b"TRACE <root>", p.stdout)

    def test_system_info(self):
        self.equivalent(
            ["--check-system-info"],
            ["--system-info"],
            0,
            "TRACE <platform> <--system-info>",
        )

    def test_config(self):
        self.equivalent(
            ["--check-config", "--conf-aide=legacy"],
            ["--config-check", "--conf-aide=legacy"],
            0,
            "TRACE <config> <--conf-aide=legacy>",
        )

    def test_doctor(self):
        self.equivalent(
            ["--check-doctor", "--plan", "--conf-aide=legacy"],
            ["--doctor", "--plan", "--conf-aide=legacy"],
            0,
            "TRACE <platform> <--doctor> <--plan>",
        )

    def test_inventory(self):
        self.equivalent(
            ["--aide-list-profiles", "--verbose"],
            ["--list-aide-profiles", "--verbose"],
            0,
            "TRACE <helper> <sysguard-aide-inventory.py> <--verbose>",
        )

    def test_offline(self):
        self.equivalent(
            ["--check-offline", "--conf-aide=legacy"],
            ["--offline", "--conf-aide=legacy"],
            77,
            "TRACE <helper> <sysguard-audit-plan.py> <--validate> <--offline>",
        )

    def test_lynis(self):
        self.equivalent(
            ["--check-lynis", "--conf-lynis=default"],
            ["--lynis", "--conf-lynis=default"],
            77,
            "TRACE <root>",
        )

    def test_rkhunter(self):
        self.equivalent(
            ["--check-rkhunter", "--conf-rkhunter=default"],
            ["--rkhunter", "--conf-rkhunter=default"],
            77,
            "TRACE <root>",
        )

    def test_aide_lifecycle(self):
        for name in ("init", "update", "compare", "promote"):
            with self.subTest(name=name):
                self.equivalent(
                    ["--aide-" + name, "--conf-aide=legacy"],
                    ["--" + name, "--conf-aide=legacy"],
                    77,
                    "TRACE <helper> <sysguard-audit-plan.py>"
                    " <--validate> <--" + name + ">",
                )

    def test_auto(self):
        self.equivalent(
            ["--check-vulnerability", "auto"],
            ["--vulnerabilities"],
            77,
            "<--validate> <--vulnerabilities>",
        )

    def test_all(self):
        self.equivalent(
            ["--check-vulnerability", "all"],
            ["--vulnerabilities-all"],
            77,
            "<--validate> <--vulnerabilities-all>",
        )

    def test_debsecan(self):
        self.equivalent(
            ["--check-vulnerability", "debsecan"],
            ["--debsecan"],
            77,
            "<--validate> <--debsecan>",
        )

    def test_oval(self):
        self.equivalent(
            ["--check-vulnerability", "oval"],
            ["--oval"],
            77,
            "<--validate> <--oval>",
        )

    def test_invalid_selector(self):
        for selector in (
            (), ("",), ("trivy",), ("OVAL",),
            ("--report",), ("unknown",),
        ):
            with self.subTest(selector=selector):
                self.reject("--check-vulnerability", *selector)

    def test_invalid_args(self):
        for args in (
            ("--check-offline", "--conf-aide=legacy",
             "--conf-aide=legacy"),
            ("--check-lynis", "--conf-aide=legacy"),
            ("--check-doctor", "--plan", "--plan"),
            ("--check-vulnerability", "all", "debsecan"),
            ("--check-vulnerability", "oval",
             "--color=never", "--color=always"),
            ("--check-system-info", "unexpected"),
        ):
            with self.subTest(args=args):
                self.reject(*args)

    def test_report_options(self):
        tail = [
            "--report=/lab/a b.json",
            "--report-format=json",
            "--report-as=operator",
            "--color=always",
        ]

        self.equivalent(
            ["--check-vulnerability", "all", *tail],
            ["--vulnerabilities-all", *tail],
            77,
            "TRACE <root> <1> </lab/a b.json> <json> <operator> <1>",
        )

        for args in (
            ("--aide-promote", "--report"),
            ("--check-doctor", "--report"),
            ("--check-lynis", "--report-format=json"),
            ("--check-vulnerability", "all", "--report", "--report"),
            ("--check-vulnerability", "auto",
             "--report", "--report-as=operator"),
        ):
            with self.subTest(args=args):
                self.reject(*args)

    def test_feed_flag(self):
        flag = "--allow-debian-feed-time-anomaly"

        for selector, old in (
            ("all", "--vulnerabilities-all"),
            ("oval", "--oval"),
        ):
            with self.subTest(selector=selector):
                self.equivalent(
                    ["--check-vulnerability", selector, flag],
                    [old, flag],
                    77,
                    "<" + flag + ">",
                )

        for selector in ("debsecan", "auto"):
            self.reject("--check-vulnerability", selector, flag)

    def test_argv_literal(self):
        text = CLI.read_text(encoding="utf-8")
        anchor = '    local command="${1:---help}"'

        self.assertEqual(text.count(anchor), 1)

        probe = self.work / "argv.sh"

        probe.write_text(
            text.replace(
                anchor,
                '    if (( $# )); then printf "%s\\0" "$@"; fi\n'
                '    return 0\n' + anchor,
                1,
            )
        )

        tail = [
            "--report=/lab/a b.json",
            "",
            "*",
            "$(touch SHOULD_NOT_EXIST)",
            "x\ny",
            "--aide-promote",
        ]

        p = self.invoke(
            "--check-vulnerability", "all", *tail,
            script=probe,
        )

        self.assertEqual(p.returncode, 0)
        self.assertEqual(
            p.stdout,
            b"".join(
                x.encode() + b"\0"
                for x in ["--vulnerabilities-all", *tail]
            ),
        )

        self.assertFalse(
            (self.work / "SHOULD_NOT_EXIST").exists()
        )

    def test_version_help(self):
        version = self.invoke("--version")

        self.assertEqual(version.returncode, 0)
        self.assertRegex(version.stdout, rb"^SYSGuard v[^\n]+\n$")
        self.assertEqual(version.stderr, b"")

        self.reject("--version", "--check-offline")

        help_result = self.invoke("--help")

        self.assertEqual(help_result.returncode, 0)
        self.assertNotIn(b"TRACE", help_result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
