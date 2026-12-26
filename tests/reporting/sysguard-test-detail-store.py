#!/usr/bin/python3
"""Offline B1 storage fixtures, no operating-system log writes."""
import errno
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch

P = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                        "usr/local/lib/sysguard/sysguard-detail-store.py"))
Error = P["DetailError"]


class StoreTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "var/log").mkdir(parents=True)
        self.fd = os.open(self.root, P["DIR_FLAGS"])
        self.addCleanup(os.close, self.fd)
        self.uid, self.gid = os.geteuid(), os.getegid()
        self.base = self.root / "var/log/sysguard/details"
        self.source = self.root / "source"
        self.source.write_bytes(b"evidence\n")
        self.source.chmod(0o600)

    def create(self):
        return P["create_at"](self.fd, self.uid, self.gid)

    def save(self, run_id, name="debsecan-raw.log", source=None):
        return P["save_at"](self.fd, self.uid, self.gid, run_id, name,
                           str(self.source if source is None else source))

    def test_create_private(self):
        run = self.create()
        for d in (self.base, self.base / run):
            st = d.stat()
            self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)),
                             (self.uid, self.gid, 0o700))

    def test_unique(self):
        self.assertNotEqual(self.create(), self.create())

    def test_no_arbitrary_parents(self):
        (self.root / "var/log").rmdir()
        with self.assertRaises(FileNotFoundError): self.create()

    def test_parent_symlink(self):
        (self.root / "var/log").rmdir()
        (self.root / "elsewhere").mkdir()
        (self.root / "var/log").symlink_to(self.root / "elsewhere")
        with self.assertRaises(OSError): self.create()
        self.assertEqual(list((self.root / "elsewhere").iterdir()), [])

    def test_parent_writable(self):
        (self.root / "var/log").chmod(0o777)
        with self.assertRaises(Error): self.create()

    def test_base_not_private(self):
        self.create()
        self.base.chmod(0o755)
        with self.assertRaises(Error): self.create()

    def test_run_not_private(self):
        run = self.create()
        (self.base / run).chmod(0o755)
        with self.assertRaises(Error): self.save(run)

    def test_run_symlink(self):
        run = self.create()
        (self.base / run).rmdir()
        (self.base / run).symlink_to(self.root)
        with self.assertRaises(OSError): self.save(run)

    def test_invalid_run(self):
        for run in ("../escape", "/", "a"*32, ""):
            with self.subTest(run=run), self.assertRaises(Error): self.save(run)

    def test_invalid_name(self):
        run = self.create()
        for name in ("../outside", "other.log", "x/y"):
            with self.subTest(name=name), self.assertRaises(Error): self.save(run,name)
        self.assertEqual(list((self.base / run).iterdir()), [])

    def test_save(self):
        run = self.create()
        self.assertEqual(self.save(run), "/var/log/sysguard/details/"+run+"/debsecan-raw.log")
        f = self.base / run / "debsecan-raw.log"
        self.assertEqual(f.read_bytes(), self.source.read_bytes())
        st = f.stat()
        self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink),
                         (self.uid, self.gid, 0o600, 1))
        self.assertEqual(list(f.parent.iterdir()), [f])

    def test_all_artifacts(self):
        run = self.create()
        for name in P["NAMES"]:
            self.save(run,name)
        self.assertEqual({x.name for x in (self.base / run).iterdir()},P["NAMES"])

    def test_large_no_truncation(self):
        run = self.create()
        data = bytes(range(256)) * 8200
        self.source.write_bytes(data)
        self.save(run)
        self.assertEqual((self.base/run/"debsecan-raw.log").read_bytes(),data)

    def test_empty_valid(self):
        run = self.create()
        self.source.write_bytes(b"")
        self.save(run)
        self.assertEqual((self.base/run/"debsecan-raw.log").stat().st_size,0)

    def test_collision(self):
        run = self.create()
        self.save(run)
        self.source.write_bytes(b"new")
        with self.assertRaisesRegex(Error,"nessuna sovrascrittura"): self.save(run)
        self.assertEqual((self.base/run/"debsecan-raw.log").read_bytes(),b"evidence\n")
        self.assertEqual(len(list((self.base/run).iterdir())),1)

    def test_existing_symlink(self):
        run = self.create()
        dest = self.base/run/"debsecan-raw.log"
        dest.symlink_to(self.root/"missing")
        with self.assertRaises(Error): self.save(run)
        self.assertTrue(dest.is_symlink())
        self.assertFalse((self.root/"missing").exists())

    def test_source_symlink(self):
        run = self.create()
        s = self.root/"alias"
        s.symlink_to(self.source)
        with self.assertRaises(OSError): self.save(run,source=s)

    def test_source_hardlink(self):
        run = self.create()
        os.link(self.source,self.root/"alias")
        with self.assertRaises(Error): self.save(run)

    def test_source_nonprivate(self):
        run = self.create()
        self.source.chmod(0o644)
        with self.assertRaises(Error): self.save(run)

    def test_source_fifo(self):
        run = self.create()
        fifo = self.root/"fifo"
        os.mkfifo(fifo,0o600)
        with self.assertRaises(Error): self.save(run,source=fifo)

    def test_disk_full(self):
        run = self.create()
        with patch.object(os,"write",side_effect=OSError(errno.ENOSPC,"full")):
            with self.assertRaises(OSError): self.save(run)
        self.assertEqual(list((self.base/run).iterdir()), [])

    def test_source_changes(self):
        run = self.create()
        original = os.read
        changed = False
        def read(fd,size):
            nonlocal changed
            data = original(fd,size)
            if not changed:
                with self.source.open("ab") as f: f.write(b"changed")
                changed = True
            return data
        with patch.object(os,"read",side_effect=read):
            with self.assertRaisesRegex(Error,"modificata"): self.save(run)
        self.assertEqual(list((self.base/run).iterdir()), [])

    def test_post_link_failure(self):
        run = self.create()
        with patch.object(os,"fsync",side_effect=[None,OSError]):
            with self.assertRaisesRegex(Error,"non confermata"): self.save(run)
        self.assertEqual((self.base/run/"debsecan-raw.log").read_bytes(),b"evidence\n")

    def test_operational_root_guard(self):
        with patch.object(os,"getresuid",return_value=(1001,)*3), patch.object(os,"open") as opened:
            self.assertEqual(P["main"](["create"]),2)
            opened.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
