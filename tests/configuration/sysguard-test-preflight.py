import contextlib
import io
import os
from pathlib import Path
import runpy
import stat
import tempfile
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "usr/local/lib/sysguard/sysguard-config-preflight.py"
CLI = ROOT / "usr/local/bin/sysguard-v2"
M = runpy.run_path(str(MODULE))
CENTRAL = M["CENTRAL"]
LEGACY = M["M"]["LEGACY_AIDE"]

class TestPreflight(unittest.TestCase):
    def simulate(self, args=(), values=None, uid=1000):
        values = values or {}
        def reader(path, **kw):
            value = values.get(path, FileNotFoundError())
            if isinstance(value, Exception):
                raise value
            return value
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), patch("os.geteuid", return_value=uid):
            rc = M["preflight"](args, reader=reader)
        return rc, out.getvalue()

    def test_absent(self):
        rc, out = self.simulate(values={LEGACY:None})
        self.assertEqual(rc, 0)
        self.assertIn("METADATA_OK", out)
        self.assertIn("NATIVE_DELEGATED", out)

    def test_missing_legacy(self):
        self.assertEqual(self.simulate()[0], 1)

    def test_unreadable_central(self):
        rc, out = self.simulate(values={CENTRAL:PermissionError()})
        self.assertEqual(rc, 10)
        self.assertIn("origine=unknown", out)
        self.assertEqual(self.simulate(values={CENTRAL:PermissionError()}, uid=0)[0], 1)

    def test_unreadable_profile(self):
        self.assertEqual(self.simulate(values={LEGACY:PermissionError()})[0], 10)
        self.assertEqual(self.simulate(values={LEGACY:PermissionError()}, uid=0)[0], 1)

    def test_bad_central_no_fallback(self):
        for v in (M["TrustError"](), OSError(), UnicodeError(), "[unknown]"):
            with self.subTest(v=v):
                self.assertEqual(self.simulate(values={CENTRAL:v, LEGACY:None})[0], 1)

    def test_override(self):
        rc,out = self.simulate(["--conf-rkhunter=/etc/other.conf"],
            {CENTRAL:"[rkhunter]\nconfig=/etc/absent.conf", LEGACY:None, "/etc/other.conf":None})
        self.assertEqual(rc, 0)
        self.assertIn("origine=cli", out)
        self.assertNotIn("/etc/absent.conf", out)

    def test_alternate_aide_pending(self):
        rc,out = self.simulate(["--conf-aide=/etc/aide/test.conf"], {"/etc/aide/test.conf":None})
        self.assertEqual(rc, 10)
        self.assertIn("AIDE_CONTRACT_PENDING", out)

    def test_explicit_missing(self):
        self.assertEqual(self.simulate(["--conf-lynis=/etc/unknown"], {LEGACY:None})[0], 1)

    def test_error_dominates_warning(self):
        self.assertEqual(self.simulate(["--conf-lynis=/etc/unknown"], {LEGACY:PermissionError()})[0], 1)

    def test_bad_args(self):
        for args in (["--unknown"], ["--conf-aide=default"], ["--conf-lynis=default","--conf-lynis=default"]):
            self.assertEqual(self.simulate(args)[0], 2)

    def test_metadata_policy(self):
        check = M["check_meta"]
        check(SimpleNamespace(st_mode=stat.S_IFREG|0o640, st_uid=0, st_nlink=1),0,False)
        check(SimpleNamespace(st_mode=stat.S_IFDIR|0o750, st_uid=0, st_nlink=2),0,True)
        for mode, uid, links in ((stat.S_IFREG|0o660,0,1),(stat.S_IFREG|0o644,1000,1),
            (stat.S_IFREG|0o644,0,2),(stat.S_IFLNK|0o777,0,1),(stat.S_IFIFO|0o600,0,1)):
            with self.subTest(mode=mode,uid=uid,links=links), self.assertRaises(M["TrustError"]):
                check(SimpleNamespace(st_mode=mode,st_uid=uid,st_nlink=links),0,False)

    def test_actual_safe_reader(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            conf=root/"etc"
            conf.mkdir(mode=0o700)
            good=conf/"good"
            good.write_text("test")
            good.chmod(0o600)
            read=lambda path, **kw: M["read_checked"](path, root=d, owner=os.getuid(), **kw)
            self.assertEqual(read("/etc/good", contents=True),"test")
            (conf/"link").symlink_to(good)
            (conf/"dirlink").symlink_to(conf, target_is_directory=True)
            os.mkfifo(conf/"fifo")
            for name in ("/etc/link","/etc/dirlink/good","/etc/fifo","/etc/../etc/good","/etc"):
                with self.subTest(name=name), self.assertRaises((M["TrustError"],OSError)):
                    read(name)
            with self.assertRaises(FileNotFoundError):
                read("/etc/missing")
            good.chmod(0o666)
            with self.assertRaises(M["TrustError"]):
                read("/etc/good")
            good.chmod(0o600)
            good.write_bytes(b"x"*(M["MAX_BYTES"]+1))
            with self.assertRaises(M["TrustError"]):
                read("/etc/good",contents=True)
            good.write_text("test")
            os.link(good,conf/"hardlink")
            with self.assertRaises(M["TrustError"]):
                read("/etc/good")
            (conf/"hardlink").unlink()
            conf.chmod(0o777)
            with self.assertRaises(M["TrustError"]):
                read("/etc/good")

    def cli(self, *args):
        return subprocess.run(["/bin/bash","--noprofile","--norc",str(CLI),*args],capture_output=True,text=True,timeout=10)

    def test_audits_root_gate(self):
        # Replace entry gate and syntax helper in a private source copy.
        # No real operational command can reach lock or scanner.
        source=CLI.read_text().replace('require_root() {','require_root() {\n    exit 77',1)
        source=source.replace('python_helper() {','python_helper() {\n    return 0',1)
        self.assertIn('exit 77',source)
        with tempfile.TemporaryDirectory() as d:
            script=Path(d)/"gate.sh"
            script.write_text(source)
            for cmd in ("--check","--offline","--init","--update","--compare","--promote","--rkhunter-propupd","--rkhunter","--debsecan","--vulnerabilities","--vulnerabilities-all","--oval","--lynis"):
                with self.subTest(cmd=cmd):
                    r=subprocess.run(["/bin/bash",str(script),cmd],capture_output=True,timeout=10)
                    self.assertEqual(r.returncode,77)

    def test_cli_negatives(self):
        for args in (("--doctor","--foo"),("--config-check","--conf-aide=default"),("--help","extra"),("--unknown",)):
            self.assertEqual(self.cli(*args).returncode,2)

    def test_help(self):
        r=self.cli("--help")
        self.assertEqual(r.returncode,0)
        for token in ("2.4.5","--config-check","--conf-aide","Versione stabile."):
            self.assertIn(token,r.stdout)

    def test_doctor_combined_status(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"bin/sysguard-v2"
            script.parent.mkdir()
            script.write_bytes(CLI.read_bytes())
            helpers=root/"lib/sysguard"
            helpers.mkdir(parents=True)
            for conf, platform, expected in ((0,0,0),(0,10,10),(10,0,10),(1,10,1),(10,1,1),(2,0,2),(127,0,1)):
                with self.subTest(conf=conf,platform=platform):
                    (helpers/"sysguard-config-preflight.py").write_text(f"raise SystemExit({conf})\n")
                    (helpers/"sysguard-doctor.py").write_text(f"raise SystemExit({platform})\n")
                    r=subprocess.run(["/bin/bash",str(script),"--doctor"],capture_output=True,timeout=10)
                    self.assertEqual(r.returncode,expected)
                    if conf != 2:
                        self.assertIn(f"Esito Doctor: {expected}\n".encode(),r.stdout)

    def test_completion(self):
        completion=ROOT/"usr/local/share/bash-completion/completions/sysguard-v2"
        r=subprocess.run(["/bin/bash","--noprofile","--norc","-c",'source "$1"; COMP_WORDS=(sysguard-v2 --doctor --conf-a); COMP_CWORD=2; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',"bash",str(completion)],capture_output=True,text=True)
        self.assertEqual(r.stdout.strip(),"--conf-aide=")

if __name__=="__main__":
    unittest.main(verbosity=2)
