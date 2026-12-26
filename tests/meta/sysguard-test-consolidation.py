#!/usr/bin/python3
import hashlib
from pathlib import Path
import runpy
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[2]
G=runpy.run_path(str(ROOT/"tests/run-all.py"))
V=G["verified_output"]
CLI=ROOT/"usr/local/bin/sysguard-v2"
COMPLETION=ROOT/"usr/local/share/bash-completion/completions/sysguard-v2"

class GateTests(unittest.TestCase):
    def test_exact(self): self.assertTrue(V("Ran 3 tests in 0.1s\n\nOK\n",0,3,"unittest"))
    def test_nonzero(self): self.assertFalse(V("Ran 3 tests in 0.1s\nOK\n",1,3,"unittest"))
    def test_wrong_count(self): self.assertFalse(V("Ran 2 tests in 0.1s\nOK\n",0,3,"unittest"))
    def test_skipped(self): self.assertFalse(V("test_a ... skipped 'x'\nRan 3 tests in 0.1s\nOK (skipped=1)\n",0,3,"unittest"))
    def test_duplicate_summary(self): self.assertFalse(V("Ran 3 tests in 0.1s\nOK\nRan 3 tests in 0.1s\nOK\n",0,3,"unittest"))
    def test_empty(self): self.assertFalse(V("",0,3,"unittest"))
    def test_config_count(self): self.assertFalse(V("SUITE SUPERATE: 11/11; TEST SUPERATI: 193/194\n",0,194,"config"))
    def test_source_parity(self):
        for name in ("sysguard-console.py","sysguard-report-model.py","sysguard-report-render.py","sysguard-report-publisher.py"):
            self.assertEqual((ROOT/"tests/reporting/lab"/name).read_bytes(),(ROOT/"usr/local/lib/sysguard"/name).read_bytes(),name)
    def test_legacy_validator(self):
        self.assertEqual(hashlib.sha256((ROOT/"lynis-validator.awk").read_bytes()).hexdigest(),"6ca5e147bc0ac45ed751d25781d7d8bb3cc8e88ba21bfdc14765b5acf143c99d")
    def test_bash_syntax(self):
        for p in (CLI,COMPLETION):
            self.assertEqual(subprocess.run(["/bin/bash","-n",str(p)],capture_output=True).returncode,0)
    def complete(self,mode,prefix):
        proc=subprocess.run(["/bin/bash","--noprofile","--norc","-c",
                             'source "$1"; COMP_WORDS=(sysguard-v2 "$2" "$3"); COMP_CWORD=2; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',
                             "bash",str(COMPLETION),mode,prefix],capture_output=True,text=True,check=True)
        return proc.stdout.split()
    def test_report_completion(self):
        for mode in ("--offline","--check","--lynis","--rkhunter","--debsecan","--oval","--vulnerabilities","--vulnerabilities-all"):
            self.assertEqual(set(self.complete(mode,"--report-format=")),{"--report-format=txt","--report-format=json"})
    def test_report_as_completion(self):
        for mode in ("--offline","--check","--lynis","--rkhunter","--debsecan","--oval","--vulnerabilities","--vulnerabilities-all"):
            self.assertEqual(set(self.complete(mode,"--report-as=")),{"--report-as=root","--report-as=operator"})
    def test_report_completion_diagnostics(self):
        for mode in ("--doctor","--config-check","--init","--rkhunter-propupd","--list-aide-profiles"):
            self.assertEqual(self.complete(mode,"--report"),[])
if __name__=="__main__":
    unittest.main(verbosity=2)
