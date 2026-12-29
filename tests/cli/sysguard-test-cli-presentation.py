"""Canonical help and completion contract; no native scanners."""
from pathlib import Path
import subprocess
import unittest

ROOT=Path(__file__).resolve().parents[2]
CLI=ROOT/"usr/local/bin/sysguard-v2"
COMPLETION=ROOT/"usr/local/share/bash-completion/completions/sysguard-v2"
CANONICAL=("--help","--version","--check-system-info","--check-config","--check-doctor",
           "--check","--check-offline","--check-hardening","--check-aide","--check-lynis",
           "--check-rkhunter","--rkhunter-propupd","--check-vulnerability",
           "--aide-list-profiles","--aide-init","--aide-update","--aide-compare","--aide-promote")
ALIASES={"--offline":"--check-offline","--lynis":"--check-lynis","--rkhunter":"--check-rkhunter",
         "--init":"--aide-init","--update":"--aide-update","--compare":"--aide-compare","--promote":"--aide-promote",
         "--list-aide-profiles":"--aide-list-profiles","--system-info":"--check-system-info",
         "--config-check":"--check-config","--doctor":"--check-doctor"}
SELECTORS={"auto":"--vulnerabilities","all":"--vulnerabilities-all","debsecan":"--debsecan","oval":"--oval"}
NOT_YET=("--check-container","--check-container-all","--check-trivy","--update-trivy-db","--trivy-update-db")
REPORT=("--report","--report=","--report-format=txt","--report-format=json","--report-as=root","--report-as=operator")
HARNESS=r'''
set -euo pipefail
source "$1"
shift
COMP_WORDS=(sysguard-v2 "$@")
COMP_CWORD=$((${#COMP_WORDS[@]}-1))
before="$(declare -p COMP_WORDS COMP_CWORD)"
_sysguard_v2
[[ "$(declare -p COMP_WORDS COMP_CWORD)" == "$before" ]]
if (( ${#COMPREPLY[@]} )); then printf '%s\0' "${COMPREPLY[@]}"; fi
'''

class PresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.help=subprocess.run(["/bin/bash",str(CLI),"--help"],capture_output=True,text=True,check=True,timeout=10).stdout
    def complete(self,*words):
        p=subprocess.run(["/bin/bash","--noprofile","--norc","-c",HARNESS,"bash",str(COMPLETION),*words],
                         capture_output=True,timeout=10)
        self.assertEqual(p.returncode,0,p.stderr)
        self.assertEqual(p.stderr,b"")
        return tuple(v.decode() for v in p.stdout.split(b"\0") if v)
    def test_help_canonical_commands(self):
        for c in CANONICAL:
            with self.subTest(command=c): self.assertIn(c,self.help.split("Compatibilita",1)[0])
    def test_help_legacy_aliases(self):
        for legacy,canonical in ALIASES.items():
            self.assertRegex(self.help,legacy+r" +-> "+canonical+r"\n")
        for selector,legacy in SELECTORS.items():
            self.assertRegex(self.help,legacy+r" +-> --check-vulnerability "+selector+r"\n")
    def test_help_aide_only(self):
        self.assertIn("--check-aide                  Solo controllo di integrita AIDE.",self.help)
        self.assertIn("--conf-aide=legacy|PATH",self.help)
    def test_help_scope_correct(self):
        self.assertIn("backend vulnerabilita automatico",self.help)
        self.assertIn("Nessun fallback in caso di errore dello scanner",self.help)
        self.assertIn("Ubuntu solo OVAL",self.help)
        self.assertIn("--check-offline non impone isolamento di rete",self.help)
    def test_help_report_options(self):
        for token in ("--report","--report-as=root|operator","--report-format=txt|json","--color=auto|always|never"):
            self.assertIn(token,self.help)
    def test_help_v25_not_advertised(self):
        for c in NOT_YET: self.assertNotIn(c,self.help)
        self.assertNotIn("trivy",self.help.lower())
    def test_help_version(self):
        result=subprocess.run(["/bin/bash",str(CLI),"--version"],capture_output=True,text=True,check=True)
        self.assertEqual(result.stdout.strip(),self.help.splitlines()[0])
    def test_completion_canonical_inventory(self):
        result=self.complete("")
        self.assertEqual(result[:len(CANONICAL)],CANONICAL)
        self.assertEqual(len(result),len(set(result)))
        self.assertEqual(set(result),set(CANONICAL)|set(ALIASES)|set(SELECTORS.values())|{"-h"})
    def test_completion_canonical_prefix(self):
        self.assertEqual(self.complete("--check-v"),("--check-vulnerability",))
        self.assertEqual(self.complete("--aide-"),tuple(c for c in CANONICAL if c.startswith("--aide-")))
    def test_completion_legacy_prefix(self):
        self.assertEqual(self.complete("--vulnerab"),("--vulnerabilities","--vulnerabilities-all"))
    def test_completion_selectors(self):
        self.assertEqual(self.complete("--check-vulnerability",""),tuple(SELECTORS))
        self.assertEqual(self.complete("--check-vulnerability","a"),("auto","all"))
        self.assertEqual(self.complete("--check-vulnerability","d"),("debsecan",))
    def test_completion_selector_required(self):
        self.assertEqual(self.complete("--check-vulnerability","--"),())
    def test_completion_invalid_selector(self):
        for s in ("trivy","OVAL","--report",""):
            self.assertEqual(self.complete("--check-vulnerability",s,"--"),())
    def test_completion_selector_tail_equivalence(self):
        for s,legacy in SELECTORS.items():
            with self.subTest(selector=s):
                for prefix in ("","--report","--allow","--conf","--color="):
                    self.assertEqual(self.complete("--check-vulnerability",s,prefix),self.complete(legacy,prefix))
    def test_completion_selector_report(self):
        for s in SELECTORS:
            self.assertEqual(self.complete("--check-vulnerability",s,"--report"),REPORT)
    def test_completion_feed_guard(self):
        for s in SELECTORS:
            expected=("--allow-debian-feed-time-anomaly",) if s in ("all","oval") else ()
            self.assertEqual(self.complete("--check-vulnerability",s,"--allow"),expected)
    def test_completion_aide_audit(self):
        self.assertEqual(self.complete("--check-aide","--conf"),("--conf-aide=",))
        self.assertEqual(self.complete("--check-aide","--report"),REPORT)
    def test_completion_aide_maintenance(self):
        for c in ("--aide-init","--aide-update","--aide-compare","--aide-promote"):
            self.assertEqual(self.complete(c,"--conf"),("--conf-aide=",))
            self.assertEqual(self.complete(c,"--report"),())
    def test_completion_alias_tail_equivalence(self):
        for legacy,canonical in ALIASES.items():
            with self.subTest(alias=legacy): self.assertEqual(self.complete(legacy,""),self.complete(canonical,""))
    def test_completion_doctor_plan(self):
        for c in ("--doctor","--check-doctor"):
            self.assertEqual(self.complete(c,"--pl"),("--plan",))
            self.assertEqual(self.complete(c,"--plan","--pl"),())
    def test_completion_diagnostic_report_excluded(self):
        for c in ("--check-system-info","--check-config","--check-doctor","--aide-list-profiles"):
            self.assertEqual(self.complete(c,"--report"),())
    def test_completion_inventory(self):
        self.assertEqual(self.complete("--aide-list-profiles","--v"),("--verbose",))
        self.assertEqual(self.complete("--aide-list-profiles","--conf"),())
    def test_completion_color_and_version(self):
        self.assertEqual(self.complete("--check-aide","--color="),("--color=auto","--color=always","--color=never"))
        self.assertEqual(self.complete("--version","--color="),())
        self.assertEqual(self.complete("--unknown","--color="),())
    def test_completion_no_future_or_expansion(self):
        for prefix in ("--check-container","--trivy","--update-trivy","$(touch /tmp/never)","*","["):
            self.assertEqual(self.complete(prefix),())

if __name__=="__main__":
    unittest.main(verbosity=2)
