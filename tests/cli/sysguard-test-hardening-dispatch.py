#!/usr/bin/python3
"""Offline dispatch and CLI tests for the hardening audit scope."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "usr/local/bin/sysguard-v2"
COMPLETION = ROOT / "usr/local/share/bash-completion/completions/sysguard-v2"

HARNESS = r'''
set -uo pipefail

CONTROLS_OK=0 WARNINGS=0 ERRORS=0 SKIPPED=0
REPORT_CAPTURE=0

info() { printf 'INFO:%s\n' "$*"; }

result_error() {
    ERRORS=$((ERRORS+1))
    printf 'ERROR:%s\n' "$*"
}

new_temp() {
    if [[ "$SCENARIO" == no_temp ]]; then return 1; fi
    REPLY="$PWD/events"
    : > "$REPLY"
}

python_helper() {
    [[ "$1:$2" == sysguard-report-offline.py:clock ]] || exit 99
    printf '2026-12-27T00:00:00Z 1000\n'
}

module_dispatch() {
    printf 'DISPATCH:%s:%s:%s\n' "$1" "$2" "$4"

    case "$2" in rkhunter|Lynis) ;; *) exit 98 ;; esac

    if [[ "$SCENARIO" == missing ||
          ( "$SCENARIO" == partial && "$2" == rkhunter ) ]]; then
        SKIPPED=$((SKIPPED+1))
        REPORT_REASON="Fixture: modulo assente"
        return 0
    fi

    CONTROLS_OK=$((CONTROLS_OK+1))
    REPORT_STARTED=1
    REPORT_REASON="Fixture: controllo completato"
    REPORT_NATIVE=0
}

combined_report_render() {
    [[ "$1" == check-hardening && -z "$3" ]] || exit 97
    if [[ "$5" == preflight ]]; then
        [[ -z "$2" ]] || exit 97
    else
        [[ -f "$2" && -z "$5" ]] || exit 97
    fi

    printf 'RENDER:%s\n' "$1"

    [[ "$SCENARIO" != render_fail ]]
}

summary() { printf 'SUMMARY\n'; }

if [[ "$SCENARIO" == explicit ]]; then
    RKHUNTER_POLICY=required
    RKHUNTER_CONF_SELECTED=/etc/rkhunter/test.conf
fi
'''


def functions():
    source = CLI.read_text()
    names = (
        "hardening_check",
        "report_offline_module",
        "check_audit_coverage",
        "preflight_report_failure",
    )
    result = []
    for name in names:
        matches = re.findall(
            rf"^{name}\(\) \{{\n.*?^\}}",
            source, re.M | re.S,
        )
        if len(matches) != 1:
            raise RuntimeError(f"Function not recognized: {name}")
        result.append(matches[0])
    return "\n".join(result)


class HardeningDispatch(unittest.TestCase):

    def exercise(self, scenario):
        script = HARNESS + "\n" + functions() + r'''
if [[ "$SCENARIO" == preflight ]]; then
    ERRORS=1
    preflight_report_failure --check-hardening
else
    hardening_check
fi
printf 'COUNTERS:%s:%s:%s:%s\n' \
    "$CONTROLS_OK" "$WARNINGS" "$ERRORS" "$SKIPPED"
'''
        with tempfile.TemporaryDirectory() as work:
            proc = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc"],
                input=script, text=True, capture_output=True,
                cwd=work, env=dict(os.environ, SCENARIO=scenario),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rows = []
            events = Path(work) / "events"

            if events.exists():
                data = events.read_bytes()
                self.assertTrue(data.endswith(b"\0"))
                fields = data[:-1].decode().split("\0")

                while fields:
                    count = int(fields[11])
                    rows.append(fields[:12 + count])
                    fields = fields[12 + count:]

            return proc.stdout, rows

    def test_normal(self):
        out, rows = self.exercise("normal")
        self.assertEqual([r[0] for r in rows], ["rkhunter", "lynis"])
        self.assertIn("RENDER:check-hardening", out)
        self.assertIn("COUNTERS:2:0:0:0", out)
        self.assertEqual(out.count("DISPATCH:"), 2)

    def test_partial(self):
        out, rows = self.exercise("partial")
        self.assertEqual([r[2] for r in rows], ["0", "1"])
        self.assertIn("COUNTERS:1:0:0:1", out)

    def test_no_coverage(self):
        out, rows = self.exercise("missing")
        self.assertEqual([r[2] for r in rows], ["0", "0"])
        self.assertIn("COUNTERS:0:0:1:2", out)

    def test_no_temp(self):
        out, rows = self.exercise("no_temp")
        self.assertEqual(rows, [])
        self.assertEqual(out.count("DISPATCH:"), 2)
        self.assertNotIn("RENDER:", out)
        self.assertIn("SUMMARY", out)

    def test_render_failure(self):
        out, rows = self.exercise("render_fail")
        self.assertEqual(len(rows), 2)
        self.assertIn("SUMMARY", out)
        self.assertEqual(out.count("DISPATCH:"), 2)

    def test_preflight_report(self):
        out, rows = self.exercise("preflight")
        self.assertEqual(rows, [])
        self.assertIn("RENDER:check-hardening", out)
        self.assertNotIn("DISPATCH:", out)
        self.assertIn("COUNTERS:0:0:1:0", out)

    def test_explicit_profile(self):
        out, rows = self.exercise("explicit")
        self.assertIn("DISPATCH:required:rkhunter:rkhunter_check", out)
        self.assertIn("DISPATCH:optional:Lynis:lynis_check", out)
        self.assertEqual(rows[0][1], "/etc/rkhunter/test.conf")

    def completion(self, *args):
        shell = r'''
source "$1"
shift
COMP_WORDS=(sysguard-v2 "$@")
COMP_CWORD=$((${#COMP_WORDS[@]}-1))
_sysguard_v2
printf '%s\n' "${COMPREPLY[@]}"
'''
        proc = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-c",
             shell, "fixture", str(COMPLETION), *args],
            text=True, capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return set(proc.stdout.splitlines()) - {""}

    def test_completion_mode(self):
        self.assertIn("--check-hardening", self.completion("--check-h"))

    def test_completion_options(self):
        self.assertEqual(
            self.completion("--check-hardening", "--conf-"),
            {"--conf-rkhunter=", "--conf-lynis="},
        )
        self.assertIn(
            "--report-format=json",
            self.completion("--check-hardening", "--report"),
        )
        self.assertNotIn(
            "--allow-debian-feed-time-anomaly",
            self.completion("--check-hardening", "--allow"),
        )

    def test_help(self):
        proc = subprocess.run(
            ["/bin/bash", str(CLI), "--help"],
            text=True, capture_output=True,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--check-hardening", proc.stdout)

    def test_invalid_cli_option(self):
        proc = subprocess.run(
            ["/bin/bash", str(CLI), "--check-hardening",
             "--conf-aide=legacy"],
            text=True, capture_output=True,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
