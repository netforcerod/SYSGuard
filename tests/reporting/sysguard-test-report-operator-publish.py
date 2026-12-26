#!/usr/bin/python3
"""A2c fixtures: privilege transition mocked, publication in private lab."""
import errno
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch

P = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                        "usr/local/lib/sysguard/sysguard-report-operator.py"))
G = P["drop_privileges"].__globals__
Error = P["OperatorError"]
Operator = P["Operator"]
O = Operator("rod", 1001, 1001)


class PrivilegeTests(unittest.TestCase):
    def setUp(self):
        for name, value in (("getresuid", (1001,)*3), ("getresgid", (1001,)*3),
                            ("getgroups", [])):
            p = patch.object(os, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)
        self.fields = dict(Uid="1001 1001 1001 1001", Gid="1001 1001 1001 1001",
                           Groups="", NoNewPrivs="1", CapInh="0", CapPrm="0",
                           CapEff="0", CapAmb="0")
        p = patch.dict(G, {"_proc_status": lambda: self.fields})
        p.start()
        self.addCleanup(p.stop)

    def test_verified(self):
        P["verify_dropped"](O)

    def test_capability_residue(self):
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            with self.subTest(key=key):
                self.fields[key] = "abcdef"
                with self.assertRaises(Error): P["verify_dropped"](O)
                self.fields[key] = "0"

    def test_no_new_privileges(self):
        self.fields["NoNewPrivs"] = "0"
        with self.assertRaises(Error): P["verify_dropped"](O)

    def test_fsuid(self):
        self.fields["Uid"] = "1001 1001 1001 0"
        with self.assertRaises(Error): P["verify_dropped"](O)

    def test_fsgid(self):
        self.fields["Gid"] = "1001 1001 1001 0"
        with self.assertRaises(Error): P["verify_dropped"](O)

    def test_missing_status(self):
        del self.fields["CapAmb"]
        with self.assertRaises(Error): P["verify_dropped"](O)

    def test_proc_unavailable(self):
        with patch.dict(G, {"_proc_status": Mock(side_effect=OSError)}):
            with self.assertRaises(Error): P["verify_dropped"](O)

    def test_entry_checks_before_open(self):
        self.fields["CapEff"] = "1"
        with patch.object(os, "open") as opened:
            with self.assertRaises(Error): P["operator_publish"](O, "/report", b"x")
            with self.assertRaises(Error): P["operator_preflight"](O, "/report")
            opened.assert_not_called()

    def test_transition_order(self):
        calls = Mock()
        with patch.dict(G, {"resolve_operator": lambda: O,
                            "_prctl": calls.prctl, "_clear_capabilities": calls.clear,
                            "verify_dropped": calls.verify}), \
             patch.object(os, "listdir", return_value=["1"]), \
             patch.object(os, "setgroups", calls.groups), \
             patch.object(os, "setresgid", calls.gid), \
             patch.object(os, "setresuid", calls.uid):
            P["drop_privileges"](O)
        self.assertEqual([str(c) for c in calls.mock_calls], [
            "call.prctl(38, 1)", "call.prctl(8, 0)", "call.prctl(47, 4)",
            "call.groups([])", "call.gid(1001, 1001, 1001)",
            "call.uid(1001, 1001, 1001)", "call.clear()",
            "call.verify(Operator(name='rod', uid=1001, gid=1001))"])

    def test_transition_refuses_mismatch(self):
        with patch.dict(G, {"resolve_operator": lambda: Operator("x", 2, 2),
                            "_prctl": Mock() }):
            with self.assertRaises(Error): P["drop_privileges"](O)
            G["_prctl"].assert_not_called()

    def test_transition_refuses_multithread(self):
        with patch.dict(G, {"resolve_operator": lambda: O, "_prctl": Mock()}), \
             patch.object(os, "listdir", return_value=["1", "2"]):
            with self.assertRaises(Error): P["drop_privileges"](O)
            G["_prctl"].assert_not_called()

    def test_failed_prctl_stops(self):
        with patch.dict(G, {"resolve_operator": lambda: O,
                            "_prctl": Mock(side_effect=OSError)}), \
             patch.object(os, "listdir", return_value=["1"]), \
             patch.object(os, "setgroups") as groups:
            with self.assertRaises(Error): P["drop_privileges"](O)
            groups.assert_not_called()


class PublicationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.fd = os.open(self.root, P["DIR_FLAGS"])
        self.addCleanup(os.close, self.fd)
        self.operator = Operator("fixture", os.geteuid(), os.getegid())

    def publish(self, path="/result", data=b"report\n"):
        return P["operator_publish_at"](self.fd, self.operator, path, data)

    def test_publish(self):
        self.assertEqual(self.publish(), "/result")
        f = self.root / "result"
        self.assertEqual(f.read_bytes(), b"report\n")
        st = f.stat()
        self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink),
                         (self.operator.uid, self.operator.gid, 0o600, 1))
        self.assertEqual(list(self.root.iterdir()), [f])

    def test_existing(self):
        f = self.root / "result"
        f.write_bytes(b"keep")
        with self.assertRaisesRegex(Error, "nessuna sovrascrittura"): self.publish()
        self.assertEqual(f.read_bytes(), b"keep")

    def test_dangling_symlink(self):
        f = self.root / "result"
        f.symlink_to("missing")
        with self.assertRaises(Error): self.publish()
        self.assertTrue(f.is_symlink())
        self.assertFalse((self.root / "missing").exists())

    def test_link_race(self):
        def collision(*args, **kwargs):
            (self.root / "result").write_bytes(b"race")
            raise FileExistsError
        with patch.object(os, "link", side_effect=collision):
            with self.assertRaisesRegex(Error, "nessuna sovrascrittura"): self.publish()
        self.assertEqual((self.root / "result").read_bytes(), b"race")
        self.assertEqual(len(list(self.root.iterdir())), 1)

    def test_no_tmpfile_support(self):
        original = os.open
        def fail(path, flags, *a, **kw):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError(errno.EOPNOTSUPP, "unsupported")
            return original(path, flags, *a, **kw)
        with patch.object(os, "open", side_effect=fail):
            with self.assertRaises(Error): self.publish()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_write_failure(self):
        with patch.object(os, "write", side_effect=OSError):
            with self.assertRaises(Error): self.publish()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_short_write(self):
        original = os.write
        with patch.object(os, "write", side_effect=lambda fd, data: original(fd, data[:1])):
            self.publish()
        self.assertEqual((self.root / "result").read_bytes(), b"report\n")

    def test_post_link_failure_retains(self):
        with patch.object(os, "fsync", side_effect=[None, OSError]):
            with self.assertRaisesRegex(Error, "destinazione da verificare"): self.publish()
        self.assertEqual((self.root / "result").read_bytes(), b"report\n")

    def test_invalid_data(self):
        for data in (b"", "text", b"x" * (1024*1024+1)):
            with self.subTest(size=len(data)), self.assertRaises(Error):
                self.publish(data=data)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_untrusted_directory(self):
        d = self.root / "shared"
        d.mkdir()
        d.chmod(0o777)
        with self.assertRaises(Error): self.publish("/shared/result")
        self.assertEqual(list(d.iterdir()), [])

    def test_symlink_directory(self):
        (self.root / "real").mkdir()
        (self.root / "alias").symlink_to("real")
        with self.assertRaises(Error): self.publish("/alias/result")
        self.assertEqual(list((self.root / "real").iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
