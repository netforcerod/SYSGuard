"""D3: inspect rootless Debian archive; no install or native scanner."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
B=runpy.run_path(str(ROOT/"packaging/build-deb.py"))
VERSION=B["VERSION"]
NAME=B["FILENAME"]


def archive(path,option,tmp):
    p=subprocess.run(["/usr/bin/dpkg-deb",option,str(path)],check=True,capture_output=True,
                     env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TMPDIR":str(tmp)},timeout=60)
    with tarfile.open(fileobj=io.BytesIO(p.stdout),mode="r:") as t:
        members={}
        for m in t:
            name=m.name.removeprefix("./")
            if name in members:
                raise AssertionError("duplicate member "+name)
            members[name]=(m,t.extractfile(m).read() if m.isfile() else None)
        return members


class Package(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.base=Path(cls.tmp.name)
        cls.deb=cls.base/NAME
        # The suite may run under a privileged CI fixture; all writes remain
        # below its own temporary directory, never install or run maintainer scripts.
        with patch.object(os,"geteuid",return_value=1000):
            cls.sha=B["build"](cls.deb)
        cls.data=archive(cls.deb,"--fsys-tarfile",cls.base)
        cls.ctrl=archive(cls.deb,"--ctrl-tarfile",cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def contents(self,path):
        return self.data[path][1]

    def test_control(self):
        text=self.ctrl["control"][1].decode()
        for field in ("Package: sysguard","Version: "+VERSION,"Architecture: all",
                      "Maintainer: Rodolfo Greco (NetForce) <maintainer@sysguard.dev>",
                      "Section: admin","Installed-Size:","Homepage: https://github.com/netforcerod/SYSGuard"):
            self.assertIn(field,text)

    def test_dependencies(self):
        text=self.ctrl["control"][1].decode()
        depends=next(l for l in text.splitlines() if l.startswith("Depends:"))
        for p in ("bash","python3 (>= 3.10)","coreutils","util-linux","apt","dpkg","sed","grep","mawk | gawk"):
            self.assertIn(p,depends)
        for p in ("aide","rkhunter","lynis","debsecan","python3-apt","openscap-scanner","libopenscap8"):
            self.assertNotIn(p,depends)
            self.assertIn(p,next(l for l in text.splitlines() if l.startswith("Suggests:")))

    def test_archive_ownership(self):
        for name,(m,_) in list(self.data.items())+list(self.ctrl.items()):
            self.assertEqual((m.uid,m.gid),(0,0),name)
            self.assertTrue(m.isdir() or m.isfile(),name)
            self.assertFalse(m.mode&0o022,name)

    def test_inventory(self):
        actual={p for p,(m,_) in self.data.items() if m.isfile()}
        projected={B["candidate"](e)[0] for e in B["LAYOUT"]["collect"]()}
        expected=projected|{"etc/sysguard/"+n for n in B["CONFIGS"]}|{
            "usr/share/doc/sysguard/"+n for n in (*B["DOCS"],"changelog.Debian.gz","REPORT-SCHEMA-v1.json","REPORT-SCHEMA-v2.json","REPORT-SCHEMA-v3.json","REPORT-SCHEMA-v5.json")}
        self.assertEqual(actual,expected)
        self.assertEqual(len(actual),51)
        for schema in ("REPORT-SCHEMA-v1.json","REPORT-SCHEMA-v2.json","REPORT-SCHEMA-v3.json","REPORT-SCHEMA-v5.json"):
            self.assertEqual(self.contents("usr/share/doc/sysguard/"+schema),
                             (ROOT/schema).read_bytes())

    def test_no_operational_state(self):
        for name in self.data:
            self.assertFalse(name.startswith(("var/","run/","usr/local/","etc/systemd/","etc/cron")))

    def test_modes(self):
        execs={n for n,(m,_) in self.data.items() if m.isfile() and m.mode&0o111}
        self.assertEqual(execs,{"usr/bin/sysguard-v2","usr/lib/sysguard/debsecan-classifier.py"})
        for name,(m,_) in self.data.items():
            self.assertEqual(m.mode,0o755 if m.isdir() or name in execs else 0o644,name)

    def test_conffiles(self):
        self.assertEqual(set(self.ctrl["conffiles"][1].decode().splitlines()),
                         {"/etc/sysguard/"+n for n in B["CONFIGS"]})

    def test_md5sums(self):
        sums=dict((p,d) for d,p in (line.split("  ",1) for line in self.ctrl["md5sums"][1].decode().splitlines()))
        expected={p for p,(m,_) in self.data.items() if m.isfile() and not p.startswith("etc/")}
        self.assertEqual(set(sums),expected)
        for p,d in sums.items():
            self.assertEqual(hashlib.md5(self.contents(p),usedforsecurity=False).hexdigest(),d)

    def test_scripts(self):
        self.assertEqual({p for p,(m,_) in self.ctrl.items() if m.isfile()},
                         {"control","conffiles","md5sums","preinst"})
        self.assertEqual(self.ctrl["preinst"][0].mode,0o755)
        self.assertNotIn(b"/var/lib/",self.ctrl["preinst"][1])

    def test_legacy_guard(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            script=base/"preinst"
            old=base/"manual-cli"
            script.write_bytes(self.ctrl["preinst"][1].replace(b"/usr/local/bin/sysguard-v2",str(old).encode()))
            def run(action):
                return subprocess.run(["/bin/sh",str(script),action],capture_output=True,text=True)
            self.assertEqual(run("install").returncode,0)
            old.write_bytes(b"manual")
            self.assertEqual(run("install").returncode,1)
            self.assertEqual(run("upgrade").returncode,1)
            self.assertEqual(old.read_bytes(),b"manual")
            self.assertEqual(run("abort-upgrade").returncode,0)
            old.unlink()
            old.symlink_to(base/"missing")
            self.assertEqual(run("install").returncode,1)
            self.assertTrue(old.is_symlink())

    def test_config_contract(self):
        conf=self.contents("etc/sysguard/aide-sysguard-v2.conf").decode()
        for field in ("database_in=file:/var/lib/sysguard/aide/aide-custom-v2.db",
                      "database_out=file:/var/lib/sysguard/aide/aide-custom-v2.db.out",
                      "database_new=file:/var/lib/sysguard/aide/aide-custom-v2.db.out"):
            self.assertIn(field,conf)
        self.assertNotIn("database_in=http",conf)
        cfg=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-config.py"))
        self.assertEqual(cfg["parse_settings"](self.contents("etc/sysguard/sysguard.conf").decode()),{})
        whitelist=self.contents("etc/sysguard/debsecan.whitelist").decode()
        self.assertTrue(all(not l.strip() or l.lstrip().startswith("#") for l in whitelist.splitlines()))
        self.assertIn("PACKAGE | SOURCE | REPOSITORY | VERSION | ARCH | CVE | ACTION",whitelist)
        self.assertIn("se applicata genera un errore operativo",whitelist)
        self.assertIn("TEMP sono sempre classificati REVIEW",whitelist)
        self.assertIn("Nessuna regola attiva predefinita.",whitelist)

    def test_versions(self):
        self.assertIn(b'VERSION="2.4.7"',self.contents("usr/bin/sysguard-v2"))
        for name in ("sysguard-doctor.py","sysguard-platform.py"):
            self.assertIn(b"SYSGuard v2.4.7",self.contents("usr/lib/sysguard/"+name))
        for p,(m,data) in self.data.items():
            if p.startswith("usr/share/man/") and m.isfile():
                text=gzip.decompress(data)
                self.assertIn(b"SYSGuard 2.4.7",text)
                self.assertNotIn(b"/usr/local",text)

    def test_manual_coverage(self):
        man=gzip.decompress(self.contents("usr/share/man/man1/sysguard-v2.1.gz"))
        self.assertIn(b"\\-\\-plan",man)
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)
            for name,(m,data) in self.data.items():
                if name.startswith("usr/share/man/") and m.isfile():
                    p=target/name.removeprefix("usr/share/man/").removesuffix(".gz")
                    p.parent.mkdir(parents=True,exist_ok=True)
                    p.write_bytes(gzip.decompress(data))
            checks=runpy.run_path(str(ROOT/"tests/documentation/test-manuals.py"))
            fn=checks["source_checks"]
            with patch.dict(fn.__globals__,{"MAN":target,"OPTIONS":checks["OPTIONS"]}):
                fn()

    def test_license(self):
        self.assertIn(b"version 3 only",self.contents("usr/share/doc/sysguard/copyright"))
        self.assertIn(b"Rodolfo Greco",self.contents("usr/share/doc/sysguard/copyright"))

    def test_validator(self):
        self.assertEqual(hashlib.sha256(self.contents("usr/lib/sysguard/lynis-validator.awk")).hexdigest(),
                         B["LAYOUT"]["VALIDATOR_SHA"])

    def test_reproducibility(self):
        other=self.base/"second"
        other.mkdir()
        target=other/NAME
        with patch.object(os,"geteuid",return_value=1000):
            self.assertEqual(B["build"](target),self.sha)
        self.assertEqual(target.read_bytes(),self.deb.read_bytes())

    def test_no_overwrite(self):
        with patch.object(os,"geteuid",return_value=1000),self.assertRaises(FileExistsError):
            B["build"](self.deb)
        self.assertEqual(hashlib.sha256(self.deb.read_bytes()).hexdigest(),self.sha)

    def test_root_refused(self):
        with patch.object(os,"geteuid",return_value=0),self.assertRaises(B["BuildError"]):
            B["build"](self.base/"anything")


if __name__=="__main__":
    unittest.main(verbosity=2)
