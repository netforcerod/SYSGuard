#!/usr/bin/python3
"""A2a identity fixtures; no real sudo, writes, or privilege changes."""
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch
import os
import pwd

P = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                        "usr/local/lib/sysguard/sysguard-report-operator.py"))
Error = P["OperatorError"]
Operator = P["Operator"]
resolve = P["resolve_operator"]


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.env = {"SUDO_USER": "rod", "SUDO_UID": "1001", "SUDO_GID": "1001"}
        self.account = pwd.struct_passwd(("rod", "x", 1001, 1001, "", "/home/rod", "/bin/bash"))
        self.addCleanup(patch.stopall)
        self.environment = patch.dict(os.environ, self.env, clear=True); self.environment.start()
        self.uid = patch.object(os, "getresuid", return_value=(0, 0, 0)).start()
        self.gid = patch.object(os, "getresgid", return_value=(0, 0, 0)).start()
        self.by_uid = patch.object(pwd, "getpwuid", return_value=self.account).start()
        self.by_name = patch.object(pwd, "getpwnam", return_value=self.account).start()
        self.groups = patch.object(os, "getgrouplist", return_value=[1001, 1010]).start()

    def test_primary(self):
        self.assertEqual(resolve(), Operator("rod", 1001, 1001))
        self.by_uid.assert_called_once_with(1001)
        self.by_name.assert_called_once_with("rod")
        self.groups.assert_called_once_with("rod", 1001)

    def test_authorized_alternate_gid(self):
        os.environ["SUDO_GID"] = "1010"
        self.assertEqual(resolve(), Operator("rod", 1001, 1010))

    def test_no_sudo_context(self):
        os.environ.clear()
        with self.assertRaises(Error): resolve()

    def test_missing_uid(self):
        del os.environ["SUDO_UID"]
        with self.assertRaises(Error): resolve()

    def test_missing_gid(self):
        del os.environ["SUDO_GID"]
        with self.assertRaises(Error): resolve()

    def test_invalid_name(self):
        for name in ("", "rod\n", "rod\x1b"):
            with self.subTest(name=name):
                os.environ["SUDO_USER"] = name
                with self.assertRaises(Error): resolve()

    def test_nonroot_caller(self):
        self.uid.return_value = (1001, 1001, 1001)
        with self.assertRaises(Error): resolve()
        self.by_uid.assert_not_called()

    def test_mixed_uid(self):
        self.uid.return_value = (1001, 0, 0)
        with self.assertRaises(Error): resolve()
        self.by_uid.assert_not_called()

    def test_mixed_gid(self):
        self.gid.return_value = (1001, 0, 0)
        with self.assertRaises(Error): resolve()
        self.by_uid.assert_not_called()

    def test_invalid_numeric_ids(self):
        for key in ("SUDO_UID", "SUDO_GID"):
            for value in ("0", "00", "-1", "+1", " 1001", "1001 ", "1.0", "１", "4294967295", "4294967296", "9"*100):
                with self.subTest(key=key, value=value):
                    with patch.dict(os.environ, {key: value}):
                        with self.assertRaises(Error): resolve()

    def test_unknown_uid(self):
        self.by_uid.side_effect = KeyError
        with self.assertRaises(Error): resolve()

    def test_unknown_name(self):
        self.by_name.side_effect = KeyError
        with self.assertRaises(Error): resolve()

    def test_mismatched_name(self):
        os.environ["SUDO_USER"] = "other"
        with self.assertRaises(Error): resolve()

    def test_mismatched_uid(self):
        os.environ["SUDO_UID"] = "1002"
        with self.assertRaises(Error): resolve()

    def test_mismatched_nss_accounts(self):
        self.by_name.return_value = pwd.struct_passwd(("rod", "x", 1001, 1002, "", "/home/rod", "/bin/bash"))
        with self.assertRaises(Error): resolve()

    def test_unauthorized_gid(self):
        os.environ["SUDO_GID"] = "999"
        with self.assertRaises(Error): resolve()

    def test_nss_failure(self):
        self.groups.side_effect = OSError("NSS failure")
        with self.assertRaises(Error): resolve()

    def test_no_privilege_changes(self):
        with patch.object(os, "setresuid") as uid, patch.object(os, "setresgid") as gid, patch.object(os, "setgroups") as groups:
            resolve()
            uid.assert_not_called()
            gid.assert_not_called()
            groups.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
