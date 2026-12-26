#!/usr/bin/python3
"""A2b offline path fixtures; never publish or modify a real operator path."""
import os
from pathlib import Path
import runpy
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

P = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                        "usr/local/lib/sysguard/sysguard-report-operator.py"))
Error = P["OperatorError"]
Operator = P["Operator"]
normal = P["operator_path"]


class PathTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fd = os.open(self.root, P["DIR_FLAGS"])
        self.addCleanup(os.close, self.fd)
        self.uid = os.geteuid()
        self.operator = Operator("rod", 1001, 1001)

    def preflight(self, path="/result.json"):
        return P["operator_preflight_at"](self.fd, self.uid, path)

    def test_absolute(self):
        self.assertEqual(normal("/home/rod/report.json"), "/home/rod/report.json")

    def test_relative(self):
        with patch.object(os, "getcwd", return_value="/home/rod"):
            self.assertEqual(normal("report.json"), "/home/rod/report.json")
            self.assertEqual(normal("./reports/report.json"), "/home/rod/reports/report.json")

    def test_root_cwd(self):
        with patch.object(os, "getcwd", return_value="/"):
            self.assertEqual(normal("./report.txt"), "/report.txt")

    def test_pwd_ignored(self):
        with patch.dict(os.environ, {"PWD": "/untrusted", "HOME": "/untrusted"}):
            with patch.object(os, "getcwd", return_value="/actual"):
                self.assertEqual(normal("report"), "/actual/report")

    def test_cwd_unavailable(self):
        with patch.object(os, "getcwd", side_effect=OSError):
            with self.assertRaises(Error): normal("report")

    def test_invalid_syntax(self):
        for path in (None, "", "/", "./", "~/report", "../report", "/a/../report",
                     "/a/./report", "././report", "a//b", "//a/b", "/a/", "./ /",
                     "/report\n.txt", "/report\x1b.txt", "/report\x7f.txt",
                     "/"+"x"*256):
            with self.subTest(path=path), self.assertRaises(Error):
                normal(path)

    def test_spaces_unicode(self):
        self.assertEqual(normal("/home/rod/report con spazi è.json"),
                         "/home/rod/report con spazi è.json")

    def test_valid_no_write(self):
        self.preflight()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_entries(self):
        (self.root/"file").write_text("unchanged")
        (self.root/"dir").mkdir()
        (self.root/"link").symlink_to("file")
        (self.root/"broken").symlink_to("missing")
        os.link(self.root/"file", self.root/"hard")
        for name in ("file", "dir", "link", "broken", "hard"):
            with self.subTest(name=name), self.assertRaisesRegex(Error, "gia esistente"):
                self.preflight("/"+name)
        self.assertEqual((self.root/"file").read_text(), "unchanged")
        self.assertEqual((self.root/"file").stat().st_nlink, 2)

    def test_missing_parent(self):
        with self.assertRaises(Error): self.preflight("/missing/report.txt")
        self.assertFalse((self.root/"missing").exists())

    def test_symlink_parent(self):
        (self.root/"actual").mkdir()
        (self.root/"alias").symlink_to("actual", target_is_directory=True)
        with self.assertRaises(Error): self.preflight("/alias/report.txt")
        self.assertEqual(list((self.root/"actual").iterdir()), [])

    def test_symlink_middle(self):
        (self.root/"actual").mkdir()
        (self.root/"nested").mkdir()
        (self.root/"nested/link").symlink_to("../actual", target_is_directory=True)
        with self.assertRaises(Error): self.preflight("/nested/link/report")
        self.assertEqual(list((self.root/"actual").iterdir()), [])

    def test_writable_parent(self):
        directory = self.root/"unsafe"; directory.mkdir()
        for mode in (0o770, 0o707, 0o777):
            with self.subTest(mode=mode):
                directory.chmod(mode)
                with self.assertRaises(Error): self.preflight("/unsafe/report.txt")

    def test_unrelated_owner(self):
        st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=2000)
        with patch.object(os, "fstat", return_value=st):
            with self.assertRaises(Error): P["trusted_operator_dir"](self.fd, 1001)

    def test_root_or_operator_owners(self):
        for uid in (0, 1001):
            st = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=uid)
            with self.subTest(uid=uid), patch.object(os, "fstat", return_value=st):
                P["trusted_operator_dir"](self.fd, 1001)

    def test_not_directory(self):
        st = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_uid=self.uid)
        with patch.object(os, "fstat", return_value=st):
            with self.assertRaises(Error): P["trusted_operator_dir"](self.fd, self.uid)

    def test_effective_access_denied(self):
        with patch.object(os, "access", return_value=False):
            with self.assertRaisesRegex(Error, "non scrivibile"): self.preflight()

    def test_readonly_fs(self):
        with patch.object(os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
            with self.assertRaisesRegex(Error, "non scrivibile"): self.preflight()

    def test_entry_refuses_root(self):
        with patch.object(os, "getresuid", return_value=(0, 0, 0)), patch.object(os, "open") as opened:
            with self.assertRaises(Error): P["operator_preflight"](self.operator, "/report.txt")
            opened.assert_not_called()

    def test_entry_refuses_saved_root(self):
        with patch.object(os, "getresuid", return_value=(1001, 1001, 0)), patch.object(os, "open") as opened:
            with self.assertRaises(Error): P["operator_preflight"](self.operator, "/report.txt")
            opened.assert_not_called()

    def test_entry_refuses_supplementary_groups(self):
        with patch.object(os, "getresuid", return_value=(1001,)*3), \
             patch.object(os, "getresgid", return_value=(1001,)*3), \
             patch.object(os, "getgroups", return_value=[1010]), patch.object(os, "open") as opened:
            with self.assertRaises(Error): P["operator_preflight"](self.operator, "/report.txt")
            opened.assert_not_called()

    def test_entry_accepts_identity_only(self):
        with patch.object(os, "getresuid", return_value=(1001,)*3), \
             patch.object(os, "getresgid", return_value=(1001,)*3), \
             patch.object(os, "getgroups", return_value=[]):
            P["require_dropped_identity"](self.operator)


if __name__ == "__main__":
    unittest.main(verbosity=2)
