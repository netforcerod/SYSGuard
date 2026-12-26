"""D2 projection contract: temporary filesystem and no native scanners."""
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"packaging/sysguard-layout.py"))
ERROR=M["LayoutError"]
CLI=M["CLI"]
LIB=M["LIB"]
EXPECTED=41


class Layout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries=M["collect"]()
        cls.by_source={e.source:e for e in cls.entries}
        cls.by_target={e.destination:e for e in cls.entries}

    def test_inventory(self):
        self.assertEqual(len(self.entries),EXPECTED)
        self.assertEqual(len(self.by_target),EXPECTED)
        self.assertEqual({e.destination for e in self.entries if e.mode==0o755},
                         {"usr/bin/sysguard-v2","usr/lib/sysguard/debsecan-classifier.py"})

    def test_no_local_paths(self):
        for e in self.entries:
            self.assertFalse(e.destination.startswith("usr/local/"))
            self.assertNotIn(b"/usr/local",e.data,e.destination)

    def test_no_operational_state(self):
        for e in self.entries:
            self.assertTrue(e.destination.startswith(("usr/bin/","usr/lib/sysguard/","usr/share/")))
        self.assertFalse(any(e.destination.endswith((".db",".conf",".whitelist")) for e in self.entries))

    def test_cli_paths(self):
        data=self.by_source[CLI].data
        for line in (b'AIDE_CONF="/etc/sysguard/aide-sysguard-v2.conf"',
                     b'DEBSECAN_CLASSIFIER="/usr/lib/sysguard/debsecan-classifier.py"',
                     b'LYNIS_VALIDATOR="/usr/lib/sysguard/lynis-validator.awk"',
                     b'AIDE_DB="/var/lib/sysguard/aide/aide-custom-v2.db"',
                     b'LOG_FILE="/var/log/sysguard-v2.log"',b'LOCK_DIR="/run/sysguard"'):
            self.assertIn(line,data)

    def test_same_validator(self):
        entry=self.by_source["lynis-validator.awk"]
        self.assertEqual(M["digest"](entry.data),M["VALIDATOR_SHA"])
        self.assertEqual(entry.mode,0o644)

    def test_manuals_and_completion(self):
        self.assertEqual(sum(p.startswith("usr/share/man/") for p in self.by_target),4)
        self.assertIn(b"/etc/sysguard/sysguard.conf",self.by_target["usr/share/man/man1/sysguard-v2.1"].data)
        self.assertIn(b"complete -F _sysguard_v2 /usr/bin/sysguard-v2",
                      self.by_target["usr/share/bash-completion/completions/sysguard-v2"].data)

    def test_source_untouched(self):
        self.assertIn(b'/usr/local/etc/sysguard/aide-sysguard-v2.conf',(ROOT/CLI).read_bytes())
        self.assertEqual(self.entries,M["collect"]())

    def test_unknown_reference(self):
        with self.assertRaises(ERROR):
            M["transform"](CLI,(ROOT/CLI).read_bytes()+b"\n# /usr/local/unexpected\n")

    def test_reference_count(self):
        with self.assertRaises(ERROR):
            M["transform"](CLI,(ROOT/CLI).read_bytes().replace(M["AIDE"].encode(),b"/etc/other"))

    def test_bad_paths(self):
        for p in ("../usr/local/bin/sysguard-v2","/usr/local/bin/sysguard-v2","usr/local/bin//x",
                  "usr/local/bin/../x","usr/local/sbin/sysguard","etc/sysguard/aide.conf"):
            with self.subTest(p=p),self.assertRaises(ERROR):
                M["destination"](p)

    def test_unknown_mapping(self):
        with self.assertRaises(ERROR):
            M["mapped"]("/usr/local/etc/unknown")

    def test_symlink_source(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"payload").symlink_to(ROOT/CLI)
            with self.assertRaises(ERROR):
                M["read_regular"](root,"payload")

    def test_tampered_payload(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            for e in self.entries:
                target=root/e.source
                target.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(ROOT/e.source,target)
            for name in ("DEV-DEPLOY-MANIFEST.tsv","DEV-PAYLOAD.sha256","MAN-DEPLOY.tsv","MAN-PAYLOAD.sha256"):
                shutil.copyfile(ROOT/name,root/name)
            with (root/CLI).open("ab") as f:
                f.write(b"\n# tamper\n")
            with self.assertRaisesRegex(ERROR,"checksum mismatch"):
                M["collect"](root)

    def test_duplicate_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"m").write_text("path\tmode\nusr/local/bin/x\t0755\nusr/local/bin/x\t0755\n")
            with self.assertRaises(ERROR):
                M["manifest"](root,"m",["path","mode"])

    def test_root_refused(self):
        with tempfile.TemporaryDirectory() as d,patch.object(os,"geteuid",return_value=0):
            target=Path(d)/"stage"
            with self.assertRaises(ERROR):
                M["project"](target)
            self.assertFalse(target.exists())

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d,patch.object(os,"geteuid",return_value=1000):
            sentinel=Path(d)/"sentinel"
            sentinel.write_bytes(b"keep")
            with self.assertRaises(FileExistsError):
                M["project"](Path(d))
            self.assertEqual(sentinel.read_bytes(),b"keep")

    def test_project_and_runtime_contract(self):
        with tempfile.TemporaryDirectory() as d,patch.object(os,"geteuid",return_value=1000):
            target=Path(d)/"stage"
            result=M["project"](target)
            self.assertEqual(result,self.entries)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o700)
            for e in result:
                p=target/e.destination
                self.assertEqual(p.read_bytes(),e.data)
                self.assertEqual(stat.S_IMODE(p.stat().st_mode),e.mode)
            p=subprocess.run(["/usr/bin/sha256sum","-c","PAYLOAD-DEB.sha256"],cwd=target,capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)
            # Load only read-only helper definitions; never execute main/audits.
            lib=target/"usr/lib/sysguard"
            config=runpy.run_path(str(lib/"sysguard-config.py"))
            preflight=runpy.run_path(str(lib/"sysguard-config-preflight.py"))
            aide=runpy.run_path(str(lib/"sysguard-aide-contract.py"))
            inventory=runpy.run_path(str(lib/"sysguard-aide-inventory.py"))
            deps=runpy.run_path(str(lib/"sysguard-audit-dependencies.py"))
            self.assertEqual(config["LEGACY_AIDE"],aide["LEGACY"])
            self.assertEqual(aide["LEGACY"],inventory["LEGACY_CONF"])
            self.assertEqual(aide["LEGACY"],"/etc/sysguard/aide-sysguard-v2.conf")
            self.assertEqual(preflight["CENTRAL"],"/etc/sysguard/sysguard.conf")
            self.assertEqual(deps["INTERNAL"]["lynis-validator"][0],"/usr/lib/sysguard/lynis-validator.awk")
            self.assertEqual(deps["INTERNAL"]["debsecan-classifier"][0],"/usr/lib/sysguard/debsecan-classifier.py")
            cli=target/"usr/bin/sysguard-v2"
            p=subprocess.run(["/bin/bash",str(cli),"--version"],capture_output=True,text=True)
            self.assertEqual((p.returncode,p.stdout),(0,"SYSGuard v2.4.5\n"))
            p=subprocess.run(["/bin/bash","-n",str(cli)],capture_output=True,text=True)
            self.assertEqual(p.returncode,0,p.stderr)


if __name__=="__main__":
    unittest.main(verbosity=2)
