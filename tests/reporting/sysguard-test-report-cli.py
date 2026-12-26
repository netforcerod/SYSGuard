#!/usr/bin/python3
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT=Path(__file__).resolve().parents[2]
LIB=ROOT/"usr/local/lib/sysguard"
H=runpy.run_path(str(LIB/"sysguard-report-publish-cli.py"))
O=runpy.run_path(str(LIB/"sysguard-report-offline.py"))
CLI=(ROOT/"usr/local/bin/sysguard-v2").read_text()
def extract(name):
    return re.search(r"^"+name+r"\(\) \{\n.*?^\}",CLI,re.M|re.S).group()
def fixture():
    return json.loads((ROOT/"tests/reporting/lab/EXAMPLE-offline.json").read_text())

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
    def run_cli(self,*args,collision=False,operator_failure=False):
        fixture_dir=tempfile.TemporaryDirectory()
        self.addCleanup(fixture_dir.cleanup)
        root=Path(fixture_dir.name)
        (root/"var/lib/sysguard").mkdir(parents=True)
        (root/"var/log").mkdir(parents=True)
        if collision: (root/"var/lib/sysguard/test report.txt").write_text("original")
        shell=r"""
set -uo pipefail
python_helper() {
    local helper="$1"; shift
    if [[ "$helper" == sysguard-report-publish-cli.py ]]; then
        if [[ "$1" == preflight-operator ]]; then
            printf 'PREFLIGHT-OPERATOR:%s\n' "$2" >&2
            [[ "$OPERATOR_FAILURE" == 0 ]] || return 2
            printf '/home/rod/pinned report.json\n'
        elif [[ "$1" == preflight ]]; then
            printf 'PREFLIGHT:%s\n' "$2"
            /usr/bin/python3 -I -c '
import os,runpy,sys
p=runpy.run_path(sys.argv[1])
fd=os.open(sys.argv[2],p["DIR_FLAGS"])
try:
    p["preflight_at"](fd,os.geteuid(),os.getegid(),sys.argv[3] or None)
except p["PublicationError"] as exc:
    print(str(exc),file=sys.stderr)
    sys.exit(2)
finally:
    os.close(fd)
' "$LIB/sysguard-report-publisher.py" "$FIXTURE_ROOT" "$2"
        else
            /usr/bin/python3 -I "$LIB/$helper" "$@"
        fi
        return
    fi
    printf 'FORWARDED:%s\n' "$*"
}
require_root() { echo ROOT; }
acquire_lock() { printf 'LOCK:report=%s:destination=%s:format=%s:as=%s\n' "$REPORT_REQUESTED" "$REPORT_DEST" "$REPORT_FORMAT" "$REPORT_AS"; return 1; }
usage() { :; }
"""
        return subprocess.run(["/bin/bash","--noprofile","--norc","-c",shell+extract("main")+'\nmain "$@"',"fixture",*args],env=dict(os.environ,LIB=str(LIB),FIXTURE_ROOT=str(root),OPERATOR_FAILURE=str(int(operator_failure))),capture_output=True,text=True)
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
    def test_preflight_before_lock(self):
        r=self.run_cli("--offline","--report")
        self.assertLess(r.stdout.index("ROOT"),r.stdout.index("PREFLIGHT:"))
        self.assertLess(r.stdout.index("PREFLIGHT:"),r.stdout.index("LOCK:"))
    def test_preflight_collision_blocks_lock(self):
        r=self.run_cli("--check","--report=/var/lib/sysguard/test report.txt",collision=True)
        self.assertEqual(r.returncode,1)
        self.assertIn("gia esistente",r.stderr)
        self.assertIn("nessuno scanner avviato",r.stderr)
        self.assertNotIn("LOCK:",r.stdout)
    def test_preflight_missing_directory_blocks_lock(self):
        r=self.run_cli("--check","--report=/missing/report.txt")
        self.assertEqual(r.returncode,1)
        self.assertIn("nessuno scanner avviato",r.stderr)
        self.assertNotIn("LOCK:",r.stdout)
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

    def test_operator_relative_pinned(self):
        r=self.run_cli("--offline","--report=./report.json","--report-as=operator")
        self.assertEqual(r.returncode,1)
        self.assertIn("PREFLIGHT-OPERATOR:./report.json",r.stderr)
        self.assertIn("destination=/home/rod/pinned report.json:format=txt:as=operator",r.stdout)
    def test_operator_failure_blocks_lock(self):
        r=self.run_cli("--offline","--report=report","--report-as=operator",operator_failure=True)
        self.assertEqual(r.returncode,1)
        self.assertIn("nessuno scanner avviato",r.stderr)
        self.assertNotIn("LOCK:",r.stdout)
    def test_explicit_root(self):
        r=self.run_cli("--offline","--report","--report-as=root")
        self.assertEqual(r.returncode,1)
        self.assertIn("as=root",r.stdout)
    def test_operator_invalid_combinations(self):
        for args in (("--offline","--report-as=operator"),("--offline","--report","--report-as=operator"),
                     ("--offline","--report=x","--report-as=root","--report-as=operator"),
                     ("--offline","--report","--report-as=user"),("--offline","--report","--report-as"),
                     ("--doctor","--report=x","--report-as=operator"),
                     ("--offline","--report=../x","--report-as=operator"),
                     ("--offline","--report=.//x","--report-as=operator")):
            with self.subTest(args=args):
                r=self.run_cli(*args)
                self.assertEqual(r.returncode,2,r.stderr)
                self.assertNotIn("ROOT",r.stdout)


class OperatorTransportTests(unittest.TestCase):
    def setUp(self):
        self.g=H["operator_command"].__globals__
        self.O=H["operator_module"]()
        self.calls=Mock()
        self.operator=self.O["Operator"]("rod",1001,1001)
        self.calls.resolve.return_value=self.operator
        self.calls.preflight.return_value="/home/rod/report"
        self.calls.publish.return_value="/home/rod/report"
        self.O.update(resolve_operator=self.calls.resolve, drop_privileges=self.calls.drop,
                      operator_preflight=self.calls.preflight,operator_publish=self.calls.publish)
        patches=patch.dict(self.g,{"operator_module":lambda:self.O,"close_extra_fds":self.calls.close})
        patches.start()
        self.addCleanup(patches.stop)

    def test_close_extra_descriptors(self):
        code = """import os,runpy,sys
m=runpy.run_path(sys.argv[1])
fd=os.open("/dev/null",os.O_RDONLY)
m["close_extra_fds"]()
try:
    os.fstat(fd)
except OSError:
    pass
else:
    raise SystemExit(1)
for n in (0,1,2): os.fstat(n)
"""
        r=subprocess.run(["/usr/bin/python3","-I","-c",code,str(LIB/"sysguard-report-publish-cli.py")],
                         input=b"",capture_output=True)
        self.assertEqual(r.returncode,0,r.stderr)

    def test_preflight_order(self):
        self.assertEqual(H["operator_command"](["preflight-operator","./report"]),0)
        self.assertEqual([x[0] for x in self.calls.mock_calls],["resolve","close","drop","preflight"])

    def test_publish_order_and_payload(self):
        with patch.object(H["sys"],"stdin",SimpleNamespace(buffer=BytesIO(json.dumps(fixture()).encode()))):
            rc=H["operator_command"](["publish-operator","/home/rod/report","json","10","10","OK","OK"])
        self.assertEqual(rc,0)
        self.assertEqual([x[0] for x in self.calls.mock_calls],["resolve","close","drop","publish"])
        self.assertEqual(self.calls.publish.call_args.args[:2],(self.operator,"/home/rod/report"))
        self.assertEqual(json.loads(self.calls.publish.call_args.args[2]),H["finalize"](fixture(),10,10,"OK","OK"))

    def test_drop_failure_no_publish(self):
        self.calls.drop.side_effect=self.O["OperatorError"]("drop failed")
        with patch.object(H["sys"],"stdin",SimpleNamespace(buffer=BytesIO(json.dumps(fixture()).encode()))):
            rc=H["operator_command"](["publish-operator","/home/rod/report","txt","10","10","OK","OK"])
        self.assertEqual(rc,2)
        self.calls.publish.assert_not_called()

    def test_invalid_snapshot_no_drop(self):
        with patch.object(H["sys"],"stdin",SimpleNamespace(buffer=BytesIO(b"bad"))):
            rc=H["main"](["publish-operator","/home/rod/report","txt","10","10","OK","OK"])
        self.assertEqual(rc,2)
        self.calls.resolve.assert_not_called()

    def test_relative_final_refused(self):
        with patch.object(H["sys"],"stdin",SimpleNamespace(buffer=BytesIO(json.dumps(fixture()).encode()))):
            rc=H["operator_command"](["publish-operator","relative","txt","10","10","OK","OK"])
        self.assertEqual(rc,2)
        self.calls.drop.assert_not_called()

    def test_invalid_identity_blocks_preflight(self):
        self.calls.resolve.side_effect=self.O["OperatorError"]("identity failed")
        self.assertEqual(H["operator_command"](["preflight-operator","report"]),2)
        self.calls.drop.assert_not_called()
        self.calls.preflight.assert_not_called()


class CleanupTests(unittest.TestCase):
    def run_cleanup(self,scenario,fmt="txt",as_mode="root"):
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
REPORT_REQUESTED=1 REPORT_DEST=/report.txt REPORT_FORMAT="${FORMAT:-txt}" REPORT_SNAPSHOT="$PWD/snapshot" REPORT_AS="$AS_MODE"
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
    if [[ "$1" == publish || "$1" == publish-operator ]]; then
        [[ "$1" == "$EXPECTED_ACTION" ]] || return 96
        shift; /usr/bin/python3 -I "$PWD/publish.py" "$LIB/$helper" "$@"
    else /usr/bin/python3 -I "$LIB/$helper" "$@"; fi
}
"""
            if scenario=="missing": snapshot.unlink()
            p=subprocess.run(["/bin/bash","--noprofile","--norc"],input=shell+extract("cleanup")+"\ntrap cleanup EXIT\nexit 10\n",cwd=d,env=dict(os.environ,LIB=str(LIB),SCENARIO=scenario,FORMAT=fmt,AS_MODE=as_mode,EXPECTED_ACTION="publish-operator" if as_mode=="operator" else "publish"),capture_output=True,text=True)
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
    def test_operator_cleanup_dispatch(self):
        rc,text=self.run_cleanup("ok","json","operator")
        self.assertEqual(rc,10)
        self.assertEqual(json.loads(text),H["finalize"](fixture(),10,10,"OK","OK"))
    def test_missing_snapshot(self):
        rc,text=self.run_cleanup("missing")
        self.assertEqual((rc,text),(1,None))

if __name__=="__main__":
    unittest.main(verbosity=2)
