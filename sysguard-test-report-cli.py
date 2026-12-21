#!/usr/bin/python3
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent
LIB=ROOT/"usr/local/lib/sysguard"
H=runpy.run_path(str(LIB/"sysguard-report-publish-cli.py"))
O=runpy.run_path(str(LIB/"sysguard-report-offline.py"))
CLI=(ROOT/"usr/local/bin/sysguard-v2").read_text()
def extract(name):
    return re.search(r"^"+name+r"\(\) \{\n.*?^\}",CLI,re.M|re.S).group()
def fixture():
    return json.loads((ROOT/"report-lab/EXAMPLE-offline.json").read_text())

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.path=self.root/"snapshot"
        self.path.touch(mode=0o600)
    def test_roundtrip(self):
        report=fixture()
        O["save_snapshot"](report,str(self.path))
        self.assertEqual(H["read_snapshot"](str(self.path)),report)
    def test_renderer_preflight(self):
        r=subprocess.run(["/usr/bin/python3","-I",str(LIB/"sysguard-report-combined.py"),
                          "render","check","","","2026-12-20T15:00:00Z 0","2.4-dev","/var/log/sysguard-v2.log",
                          "preflight","0","0","1","0","0","0","93",str(self.path)],
                         capture_output=True,text=True)
        self.assertEqual(r.returncode,0,r.stderr)
        report=H["read_snapshot"](str(self.path))
        self.assertTrue(report["preflight_failed"])
        self.assertIn("Preflight globale fallito",r.stdout)
        self.assertIn("Rilascio lock: OK",H["R"]["plain"](H["finalize"](report,1,1,"OK","OK")))
    def test_mode(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError): O["save_snapshot"](fixture(),str(self.path))
        with self.assertRaises(ValueError): H["read_snapshot"](str(self.path))
    def test_symlink(self):
        self.path.unlink()
        target=self.root/"target"; target.write_text("unchanged")
        self.path.symlink_to(target)
        with self.assertRaises(OSError): O["save_snapshot"](fixture(),str(self.path))
        with self.assertRaises(OSError): H["read_snapshot"](str(self.path))
        self.assertEqual(target.read_text(),"unchanged")
    def test_hardlink(self):
        os.link(self.path,self.root/"alias")
        with self.assertRaises(ValueError): O["save_snapshot"](fixture(),str(self.path))
    def test_invalid_json(self):
        self.path.write_text("invalid")
        with self.assertRaises(ValueError): H["read_snapshot"](str(self.path))
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError): H["parse"](b'{"host":"one","host":"two"}')
    def test_finalize_success(self):
        s=H["finalize"](fixture(),10,10,"OK","OK")
        self.assertIn("Codice processo se pubblicazione riuscita: 10",H["R"]["plain"](s))
    def test_finalize_cleanup_failure(self):
        s=H["finalize"](fixture(),10,1,"ERROR","OK")
        text=H["R"]["plain"](s)
        self.assertIn("Codice uscita audit: 10",text)
        self.assertIn("Pulizia temporanei: ERROR",text)
        self.assertIn("Codice processo se pubblicazione riuscita: 1",text)
    def test_stale_snapshot(self):
        with self.assertRaises(ValueError): H["finalize"](fixture(),1,1,"OK","OK")
    def test_bad_finalization(self):
        with self.assertRaises(ValueError): H["finalize"](fixture(),10,10,"ERROR","OK")
    def test_republish_finalized_rejected(self):
        s=H["finalize"](fixture(),10,10,"OK","OK")
        with self.assertRaises(ValueError): H["parse"](json.dumps(s).encode())

class ParserTests(unittest.TestCase):
    def run_cli(self,*args):
        shell=r"""
set -uo pipefail
python_helper() {
    local helper="$1"; shift
    if [[ "$helper" == sysguard-report-publish-cli.py ]]; then /usr/bin/python3 -I "$LIB/$helper" "$@"; return; fi
    printf 'FORWARDED:%s\n' "$*"
}
require_root() { echo ROOT; }
acquire_lock() { printf 'LOCK:report=%s:destination=%s:format=%s\n' "$REPORT_REQUESTED" "$REPORT_DEST" "$REPORT_FORMAT"; return 1; }
usage() { :; }
"""
        return subprocess.run(["/bin/bash","--noprofile","--norc","-c",shell+extract("main")+'\nmain "$@"',"fixture",*args],env=dict(os.environ,LIB=str(LIB)),capture_output=True,text=True)
    def test_valid_default(self):
        r=self.run_cli("--offline","--report","--color=always")
        self.assertEqual(r.returncode,1)
        self.assertIn("LOCK:report=1:destination=",r.stdout)
        self.assertIn("FORWARDED:--validate --offline",r.stdout)
    def test_valid_explicit(self):
        r=self.run_cli("--check","--report=/var/lib/sysguard/test report.txt","--report-format=txt","--conf-aide=legacy")
        self.assertEqual(r.returncode,1)
        self.assertIn("destination=/var/lib/sysguard/test report.txt",r.stdout)
        self.assertIn("FORWARDED:--validate --check --conf-aide=legacy",r.stdout)
    def test_valid_json(self):
        r=self.run_cli("--offline","--report-format=json","--report")
        self.assertEqual(r.returncode,1)
        self.assertIn("LOCK:report=1:destination=:format=json",r.stdout)
    def test_mixed_formats(self):
        for args in (("--offline","--report","--report-format=txt","--report-format=json"),
                     ("--offline","--report-format=json"),("--doctor","--report","--report-format=json")):
            r=self.run_cli(*args)
            self.assertEqual(r.returncode,2)
            self.assertNotIn("ROOT",r.stdout)
    def test_invalid(self):
        for args in (("--doctor","--report"),("--offline","--report="),("--offline","--report=relative"),
                     ("--offline","--report=/a/../x"),("--offline","--report","--report"),("--offline","--report-format=txt"),
                     ("--check","--report","--report-format=xml"),("--check","--report","--report-format=txt","--report-format=txt")):
            with self.subTest(args=args):
                r=self.run_cli(*args)
                self.assertEqual(r.returncode,2,r.stderr)
                self.assertNotIn("ROOT",r.stdout)

class CleanupTests(unittest.TestCase):
    def run_cleanup(self,scenario,fmt="txt"):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            snapshot=root/"snapshot"; snapshot.touch(mode=0o600)
            O["save_snapshot"](fixture(),str(snapshot))
            (root/"scan.tmp").write_text("data")
            publisher=root/"publish.py"
            publisher.write_text("""
import os,sys,runpy
from pathlib import Path
h=runpy.run_path(sys.argv[1])
root=Path.cwd()
if not (root/"released").exists(): sys.exit(99)
if (root/"snapshot").exists(): sys.exit(98)
_,_,dest,fmt,audit,rc,cleanup,lock=sys.argv
if cleanup=="OK" and (root/"scan.tmp").exists(): sys.exit(97)
r=h["finalize"](h["parse"](sys.stdin.buffer.read()),int(audit),int(rc),cleanup,lock)
fd=os.open(root,h["P"]["DIR_FLAGS"])
try: h["P"]["publish_at"](r,fd,os.geteuid(),os.getegid(),dest,fmt=fmt)
finally: os.close(fd)
""")
            if scenario=="collision": (root/"report.txt").write_text("original")
            shell=r"""
set -uo pipefail
REPORT_REQUESTED=1 REPORT_DEST=/report.txt REPORT_FORMAT="${FORMAT:-txt}" REPORT_SNAPSHOT="$PWD/snapshot"
TMP_FILES=("$PWD/snapshot" "$PWD/scan.tmp")
LOCK_FD=9 LOG_FILE="$PWD/log"
timestamp() { echo now; }
rm() {
    if [[ "$SCENARIO" == cleanup && "$*" == *scan.tmp ]]; then return 1; fi
    /usr/bin/rm "$@"
}
release_lock() {
    : > "$PWD/released"
    [[ "$SCENARIO" != lock ]]
}
python_helper() {
    local helper="$1"; shift
    if [[ "$1" == publish ]]; then shift; /usr/bin/python3 -I "$PWD/publish.py" "$LIB/$helper" "$@"
    else /usr/bin/python3 -I "$LIB/$helper" "$@"; fi
}
"""
            if scenario=="missing": snapshot.unlink()
            p=subprocess.run(["/bin/bash","--noprofile","--norc"],input=shell+extract("cleanup")+"\ntrap cleanup EXIT\nexit 10\n",cwd=d,env=dict(os.environ,LIB=str(LIB),SCENARIO=scenario,FORMAT=fmt),capture_output=True,text=True)
            file=root/"report.txt"
            return p.returncode,file.read_text() if file.exists() else None
    def test_success(self):
        rc,text=self.run_cleanup("ok")
        self.assertEqual(rc,10); self.assertIn("Rilascio lock: OK",text)
    def test_cleanup_error(self):
        rc,text=self.run_cleanup("cleanup")
        self.assertEqual(rc,1); self.assertIn("Pulizia temporanei: ERROR",text)
    def test_lock_error(self):
        rc,text=self.run_cleanup("lock")
        self.assertEqual(rc,1); self.assertIn("Rilascio lock: ERROR",text)
    def test_collision(self):
        rc,text=self.run_cleanup("collision")
        self.assertEqual((rc,text),(1,"original"))
    def test_json_success(self):
        rc,text=self.run_cleanup("ok","json")
        self.assertEqual(rc,10)
        report=json.loads(text)
        self.assertEqual(report,H["finalize"](fixture(),10,10,"OK","OK"))
    def test_json_cleanup_error(self):
        rc,text=self.run_cleanup("cleanup","json")
        self.assertEqual(rc,1)
        self.assertEqual(json.loads(text)["finalization"],{"cleanup":"ERROR","lock":"OK","process_exit_if_saved":1})
    def test_json_collision(self):
        self.assertEqual(self.run_cleanup("collision","json"),(1,"original"))
    def test_missing_snapshot(self):
        rc,text=self.run_cleanup("missing")
        self.assertEqual((rc,text),(1,None))

if __name__=="__main__":
    unittest.main(verbosity=2)
