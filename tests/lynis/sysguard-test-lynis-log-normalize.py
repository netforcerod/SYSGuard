#!/usr/bin/python3
import runpy
import re
import tempfile
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "usr/local/lib/sysguard/sysguard-lynis-log-normalize.py"
normalize = runpy.run_path(str(HELPER))["normalize"]

class NormalizerTests(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(normalize(b"plain\ttext\n"), b"plain\ttext\n")
    def test_utf8(self):
        data = "più informazioni: già verificato\n".encode()
        self.assertEqual(normalize(data), data)
    def test_lynis_sample(self):
        self.assertEqual(normalize(b"\x1b[2C- Detecting OS... \x1b[41C [ DONE ]"), b"  - Detecting OS... " + b" "*41 + b" [ DONE ]")
    def test_zero(self):
        self.assertEqual(normalize(b"\x1b[0Cx\x1b[0C"), b"x")
    def test_omitted(self):
        self.assertEqual(normalize(b"\x1b[Cx"), b" x")
    def test_boundary(self):
        self.assertEqual(normalize(b"\x1b[256C"), b" "*256)
    def test_large(self):
        for count in (b"257", b"999", b"999999999999999999999"):
            raw = b"\x1b["+count+b"C"
            self.assertEqual(normalize(raw), b"\\x1b"+raw[1:])
    def test_sgr(self):
        self.assertEqual(normalize(b"\x1b[93mwarn\x1b[0m \x1b[38;5;208mok\x1b[m"), b"warn ok")
    def test_unknown(self):
        for raw in (b"\x1b[2J", b"\x1b]title\x07", b"\x1b[?25l", b"\x1b", b"\x1b[12"):
            self.assertEqual(normalize(raw), b"\\x1b"+raw[1:])
    def test_binary(self):
        self.assertEqual(normalize(b"\xff\x00\x80\x1b[2C\xfe"), b"\xff\x00\x80  \xfe")
    def test_multiple(self):
        raw = b"\x1b[2Cfoo\x1b[31mbar\x1b[0m\x1b[4C\x1b[2J"
        self.assertEqual(normalize(raw), b"  foobar    \\x1b[2J")
    def test_cli(self):
        raw = b"\x1b[2Cx\r\n\x1b[0Cy\n\x1b[31m" + "già".encode()
        result = subprocess.run([sys.executable,"-I",str(HELPER)], input=raw, capture_output=True, check=True)
        self.assertEqual(result.stdout, b"  x\r\ny\n" + "già".encode())
        self.assertEqual(result.stderr, b"")
    def test_filter_failure_no_append(self):
        source=(ROOT/"usr/local/bin/sysguard-v2").read_text()
        func=re.search(r"^lynis_check\(\) \{\n.*?^\}",source,re.M|re.S).group()
        script=r"""
set -uo pipefail
LYNIS=mock
AWK=/usr/bin/awk
LYNIS_REPORT="$PWD/report"
LYNIS_VALIDATOR="$PWD/validator"
: > "$LYNIS_VALIDATOR"
info() { :; }
check_program() { return 0; }
new_temp() { REPLY="$(mktemp "$PWD/tmp.XXXXXX")"; }
mock() { printf '\033[2Craw'; return 78; }
log_only() { printf '%s\n' "$*"; }
log_append() { echo APPENDED; exit 99; }
python_helper() { printf 'partial'; return 2; }
logging_fatal() { echo "$*"; exit 1; }
result_error() { exit 98; }
"""
        with tempfile.TemporaryDirectory() as directory:
            result=subprocess.run(["/bin/bash","--noprofile","--norc"],input=script+func+"\nlynis_check\n",cwd=directory,text=True,capture_output=True)
            self.assertEqual(result.returncode,1,result.stderr)
            self.assertIn("Codice uscita Lynis: 78",result.stdout)
            self.assertIn("Normalizzazione output Lynis fallita",result.stdout)
            self.assertNotIn("APPENDED",result.stdout)
    def test_all_escape_bytes(self):
        for second in range(256):
            self.assertNotIn(b"\x1b", normalize(b"\x1b"+bytes([second])))

if __name__ == "__main__":
    unittest.main(verbosity=2)
