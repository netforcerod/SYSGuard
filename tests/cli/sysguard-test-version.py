#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Rodolfo Greco (NetForce)
"""Read-only CLI version and completion fixtures; no operational audit."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "usr/local/bin/sysguard-v2"
COMPLETION = ROOT / "usr/local/share/bash-completion/completions/sysguard-v2"
VERSION = re.search(r'^VERSION="([^"]+)"$', CLI.read_text(), re.M).group(1)
EXPECTED = f"SYSGuard v{VERSION}\n"


class VersionTests(unittest.TestCase):
    def cli(self, *args, script=CLI, cwd=None, env=None):
        return subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", str(script), *args],
            cwd=cwd, env=env, capture_output=True, text=True, timeout=10,
        )

    def assert_version(self, result):
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, EXPECTED, ""))

    def test_exact(self):
        self.assert_version(self.cli("--version"))

    def test_standalone_no_helpers_or_external_commands(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            script = root / "sysguard-v2"
            script.write_bytes(CLI.read_bytes())
            self.assert_version(self.cli("--version", script=script,
                                         cwd=root, env={"PATH": "/nonexistent"}))
            self.assertEqual(list(root.iterdir()), [script])

    def test_no_color(self):
        env = dict(os.environ, TERM="xterm-256color", COLORTERM="truecolor")
        self.assert_version(self.cli("--version", env=env))
        self.assert_version(self.cli("--version", env=dict(env, NO_COLOR="1")))

    def test_help(self):
        result = self.cli("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("sysguard-v2 --version", result.stdout)

    def test_reject_other_command(self):
        for arg in ("--offline", "--help", "--version"):
            with self.subTest(arg=arg):
                result = self.cli("--version", arg)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_reject_options(self):
        for arg in ("--color=always", "--report", "--report-format=json",
                    "--conf-aide=legacy", "extra"):
            with self.subTest(arg=arg):
                result = self.cli("--version", arg)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")

    def test_reject_as_diagnostic_option(self):
        for cmd in ("--help", "--system-info"):
            with self.subTest(cmd=cmd):
                self.assertEqual(self.cli(cmd, "--version").returncode, 2)

    def test_reject_as_audit_option_before_root(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "bin").mkdir()
            (root / "lib").mkdir()
            (root / "lib/sysguard").symlink_to(ROOT / "usr/local/lib/sysguard",
                                               target_is_directory=True)
            script = root / "bin/sysguard-v2"
            text = CLI.read_text()
            self.assertEqual(text.count("require_root() {"), 1)
            script.write_text(text.replace("require_root() {",
                                           "require_root() {\n    exit 77", 1))
            self.assertEqual(self.cli("--offline", "--version", script=script).returncode, 2)

    def complete(self, *words):
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-c",
             'source "$1"; shift; COMP_WORDS=(sysguard-v2 "$@"); '
             'COMP_CWORD=$(("${#COMP_WORDS[@]}"-1)); _sysguard_v2; '
             'printf "%s\\n" "${COMPREPLY[@]}"', "bash", str(COMPLETION), *words],
            capture_output=True, text=True, check=True, timeout=10)
        return result.stdout.split()

    def test_completion_first_word(self):
        self.assertEqual(self.complete("--ver"), ["--version"])

    def test_no_completion_after_version(self):
        for prefix in ("", "--", "--color=a"):
            with self.subTest(prefix=prefix):
                self.assertEqual(self.complete("--version", prefix), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
