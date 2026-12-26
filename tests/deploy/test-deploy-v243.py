#!/usr/bin/python3
"""Synthetic update/rollback using an explicitly supplied v2.4.2 source tree."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[2] / "deploy"
M = runpy.run_path(str(HERE / "deploy-v243.py"))
NEW, OLD = M["NEW"], M["OLD"]
BASE, TARGET, MODES = M["BASE_RUNTIME"], M["TARGET_RUNTIME"], M["MODES"]
Tx, Refused = M["Transaction"], M["Refused"]
UID, GID = os.geteuid(), os.getegid()
CLI = "usr/local/bin/sysguard-v2"
ADDED = set(NEW) - set(OLD)
FIRST_NEW = next(p for p in NEW if p in ADDED)
FIRST_OLD = next(iter(OLD))
UNCHANGED = next(p for p in BASE if p not in NEW)
BASE_SOURCE = None


def read_hashes(name):
    return {path: h for h, path in (line.split("  ", 1) for line in
            (HERE.parent / name).read_text().splitlines())}


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        home = Path(self.tmp.name)
        self.root, self.stage = home / "root", home / "stage"
        self.root.mkdir(mode=0o700); self.stage.mkdir(mode=0o700)
        for rel, sha in BASE.items():
            src = BASE_SOURCE / rel
            self.assertEqual(M["digest"](src), sha, rel)
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst); dst.chmod(int(MODES[rel], 8))
            os.setxattr(dst, "user.sysguard-lab", b"v242")
        for rel in NEW:
            new = self.stage / "new" / rel
            new.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(HERE.parent / rel, new)
        for rel in ("usr/local/lib/sysguard/lynis-validator.awk",
                    "usr/local/etc/sysguard/aide-sysguard-v2.conf",
                    "usr/local/etc/sysguard/debsecan.whitelist",
                    "var/lib/sysguard/aide/aide-custom-v2.db",
                    "var/lib/sysguard/aide-profiles/test/aide.db",
                    "var/log/sysguard/reports/old.json",
                    "var/log/sysguard/details/old/correlation.log",
                    "var/log/sysguard-v2.log",
                    "etc/rkhunter.conf", "etc/lynis/default.prf",
                    "var/log/lynis-report.dat", "var/log/lynis.log"):
            dst = self.root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel.endswith(".awk"):
                shutil.copyfile(HERE.parent / "lynis-validator.awk", dst)
            else:
                dst.write_text("synthetic evidence: " + rel)
        self.data = M["protected_snapshot"](self.root)
        self.original = {p: M["meta"](self.root / p, UID, GID) for p in BASE}
        self.addCleanup(self.check_data)

    def check_data(self):
        self.assertEqual(self.data, M["protected_snapshot"](self.root))

    def prepare(self):
        with contextlib.redirect_stdout(io.StringIO()):
            M["prepare"](self.root, self.stage, UID, GID)
        return Tx(self.root, self.stage, UID, GID)

    def check_base(self):
        M["runtime_check"](self.root, BASE, UID, GID)
        for p, m in self.original.items():
            self.assertEqual(M["meta"](self.root / p, UID, GID), m, p)
        for p in ADDED:
            self.assertFalse(os.path.lexists(self.root / p), p)

    def upgrade(self, tx, fault=None):
        with contextlib.redirect_stdout(io.StringIO()):
            tx.upgrade(fault)

    def rollback(self, tx):
        with contextlib.redirect_stdout(io.StringIO()):
            tx.rollback()

    def test_contract(self):
        self.assertEqual(BASE, read_hashes("BASE-PAYLOAD.sha256") | read_hashes("BASE-MAN-PAYLOAD.sha256"))
        self.assertEqual(TARGET, read_hashes("PAYLOAD.sha256") | read_hashes("MAN-PAYLOAD.sha256"))
        self.assertEqual((len(BASE), len(TARGET), len(NEW), len(OLD)), (30, 33, 12, 9))
        self.assertEqual(set(NEW), {p for p in TARGET if TARGET[p] != BASE.get(p)})
        self.assertEqual(list(NEW)[-1], CLI)
        self.assertEqual(len(ADDED), 3)

    def test_prepare_only(self):
        t = self.prepare()
        t.require_old()
        self.check_base()
        self.assertFalse(t.journal.exists())
        inventory = json.loads((t.backup / "inventory.json").read_text())
        self.assertEqual({p for p, m in inventory.items() if m is None}, ADDED)

    def test_full(self):
        t = self.prepare()
        self.upgrade(t)
        t.verify_installed()
        M["runtime_check"](self.root, TARGET, UID, GID)
        for p in ADDED:
            self.assertEqual(M["meta"](self.root / p, UID, GID)["mode"], "0644")
        for version in ("2.4.3", "2.4.2"):
            result = subprocess.run(["/bin/bash", str(self.root / CLI), "--version"], capture_output=True, text=True)
            self.assertEqual((result.returncode, result.stdout), (0, f"SYSGuard v{version}\n"))
            if version == "2.4.3":
                self.rollback(t)
                self.check_base()

    def interrupted(self, when, selected):
        t = self.prepare()
        def stop(point, rel):
            if point == when and rel == selected:
                raise RuntimeError("controlled fault")
        with self.assertRaises(RuntimeError):
            self.upgrade(t, stop)
        self.rollback(Tx(self.root, self.stage, UID, GID))
        self.check_base()

    def test_before_existing(self): self.interrupted("before", FIRST_OLD)
    def test_after_existing(self): self.interrupted("after", FIRST_OLD)
    def test_before_new(self): self.interrupted("before", FIRST_NEW)
    def test_after_new(self): self.interrupted("after", FIRST_NEW)
    def test_after_cli(self): self.interrupted("after", CLI)

    def test_tampered_new_refuses_rollback(self):
        t = self.prepare()
        self.upgrade(t)
        (self.root / FIRST_NEW).write_bytes(b"unexpected")
        with self.assertRaises(Refused):
            self.rollback(t)
        self.assertEqual((self.root / FIRST_NEW).read_bytes(), b"unexpected")

    def test_tampered_backup(self):
        t = self.prepare()
        self.upgrade(t)
        (t.backup / "files" / FIRST_OLD).write_bytes(b"unexpected")
        with self.assertRaises(Refused):
            Tx(self.root, self.stage, UID, GID)

    def test_duplicate_upgrade(self):
        t = self.prepare()
        self.upgrade(t)
        with self.assertRaises(Refused): self.upgrade(t)

    def test_duplicate_prepare(self):
        self.prepare()
        with self.assertRaises(Refused): self.prepare()
        self.check_base()

    def test_existing_new_path(self):
        p = self.root / FIRST_NEW
        p.write_text("already exists")
        with self.assertRaises(Refused): self.prepare()
        self.assertEqual(p.read_text(), "already exists")

    def test_symlink_new_path(self):
        p = self.root / FIRST_NEW
        p.symlink_to(self.root / FIRST_OLD)
        with self.assertRaises(Refused): self.prepare()
        self.assertTrue(p.is_symlink())

    def test_unchanged_runtime_tamper(self):
        (self.root / UNCHANGED).write_bytes(b"unexpected")
        with self.assertRaises(Refused): self.prepare()

    def test_old_mode(self):
        (self.root / FIRST_OLD).chmod(0o666)
        with self.assertRaises(Refused): self.prepare()

    def test_payload_tamper(self):
        (self.stage / "new" / FIRST_NEW).write_bytes(b"unexpected")
        with self.assertRaises(Refused): self.prepare()

    def test_rollback_refuses_missing_new_file(self):
        t = self.prepare()
        self.upgrade(t)
        (self.root / FIRST_NEW).unlink()
        with self.assertRaises(Refused): self.rollback(t)


if __name__ == "__main__":
    if len(sys.argv) != 2 or UID == 0:
        sys.exit("Uso come utente non root: test-deploy-v243.py /percorso/sorgenti-v2.4.2")
    BASE_SOURCE = Path(sys.argv.pop()).resolve(strict=True)
    unittest.main(verbosity=2)
