import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-aide-cycle.py"))
Error=M["Error"]

class CycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        config="/etc/test.conf"
        self.cfg=self.root/"etc/test.conf"
        self.cfg.parent.mkdir(mode=0o700)
        self.dir=self.root/"var/lib/sysguard/aide-profiles/test"
        self.dir.mkdir(parents=True,mode=0o700)
        self.dir.parent.chmod(0o700)
        self.cfg.write_text("database_in=file:/var/lib/sysguard/aide-profiles/test/aide.db\ndatabase_out=file:/var/lib/sysguard/aide-profiles/test/aide.db.out\ndatabase_new=file:/var/lib/sysguard/aide-profiles/test/aide.db.out\ngzip_dbout=no\nreport_url=stdout\n/etc R\n")
        self.cfg.chmod(0o600)
        self.store=M["ProfileStore"](config,root=str(self.root),owner=os.getuid())
        self.calls=[]
        self.codes={}
        self.approve=True
        self.cycle=M["Cycle"](self.store,self.runner,lambda token,rc:self.approve)

    def runner(self,command,c):
        self.calls.append(command)
        if command in ("--init","--update"):
            p=self.dir/M["OUT"]
            p.write_bytes(command.encode())
            p.chmod(0o600)
        return self.codes.get(command,0)

    def initialize(self):
        self.assertEqual(self.cycle.run("init").status,"candidate-created")
        self.assertEqual(self.cycle.run("promote").status,"promoted")

    def update(self):
        self.initialize()
        self.codes["--update"]=4
        self.assertEqual(self.cycle.run("update").code,10)

    def test_full_cycle(self):
        self.initialize()
        self.assertEqual(self.cycle.run("check").code,0)
        self.codes["--update"]=4
        self.codes["--compare"]=4
        self.assertEqual(self.cycle.run("update").code,10)
        self.assertEqual(self.cycle.run("compare").code,10)
        old=self.store.state()[1]
        new=self.store.state()[2]
        self.assertEqual(self.cycle.run("promote").code,0)
        self.assertEqual(self.store.state()[1:],(new,None))
        backups=list(self.dir.glob("aide.db.bak-*"))
        self.assertEqual(len(backups),1)
        import hashlib
        self.assertEqual(hashlib.sha256(backups[0].read_bytes()).hexdigest(),old)
        self.assertEqual(len(list(self.dir.glob("aide.db.json.bak-*"))),1)
        self.assertFalse((self.dir/M["JOURNAL"]).exists())

    def test_initial_promotion_no_compare(self):
        self.initialize()
        self.assertNotIn("--compare",self.calls)
        self.assertEqual(len(list(self.dir.glob("*.bak-*"))),0)

    def test_declined(self):
        self.update()
        state=self.store.state()
        self.approve=False
        self.assertEqual(self.cycle.run("promote").status,"cancelled")
        self.assertEqual(self.store.state(),state)
        self.assertFalse((self.dir/M["JOURNAL"]).exists())

    def test_compare_error(self):
        self.update()
        state=self.store.state()
        self.codes["--compare"]=15
        self.assertEqual(self.cycle.run("promote").code,1)
        self.assertEqual(self.store.state(),state)

    def test_config_error(self):
        self.codes["--config-check"]=15
        self.assertEqual(self.cycle.run("init").code,1)
        self.assertEqual(self.calls,["--config-check"])

    def test_init_native_error_orphan(self):
        self.codes["--init"]=15
        self.assertEqual(self.cycle.run("init").code,1)
        with self.assertRaises(Error): self.store.state()

    def test_missing_baseline_check(self):
        with self.assertRaises(Error): self.cycle.run("check")
        self.assertNotIn("--check",self.calls)

    def test_changed_after_confirmation(self):
        self.update()
        def confirm(token,rc):
            (self.dir/M["OUT"]).write_bytes(b"tamper")
            return True
        self.cycle.confirm=confirm
        with self.assertRaises(Error): self.cycle.run("promote")
        self.assertFalse((self.dir/M["JOURNAL"]).exists())

    def test_backup_failure_blocks(self):
        self.update()
        with patch.object(self.store,"backup_copy",side_effect=OSError("test")):
            with self.assertRaises(OSError): self.cycle.run("promote")
        self.assertTrue((self.dir/M["JOURNAL"]).exists())
        with self.assertRaises(Error): self.store.state()
        with self.assertRaises(Error): self.cycle.run("check")

    def test_interruption_after_replace(self):
        self.update()
        original=self.store.publish
        def fail(fd,name,record,**kw):
            if name==M["BASE_META"]:
                raise OSError("test")
            return original(fd,name,record,**kw)
        with patch.object(self.store,"publish",side_effect=fail):
            with self.assertRaises(OSError): self.cycle.run("promote")
        self.assertTrue((self.dir/M["JOURNAL"]).exists())
        self.assertFalse((self.dir/M["OUT"]).exists())
        self.assertEqual(len(list(self.dir.glob("aide.db.bak-*"))),1)
        with self.assertRaises(Error): self.store.state()

    def test_existing_journal_blocks_every_operation(self):
        self.initialize()
        p=self.dir/M["JOURNAL"]
        p.write_text("{}")
        p.chmod(0o600)
        self.calls.clear()
        for op in ("check","compare","init","update","promote"):
            with self.subTest(op=op),self.assertRaises(Error): self.cycle.run(op)
        self.assertEqual(self.calls,[])

    def test_journal_symlink_blocks(self):
        p=self.dir/M["JOURNAL"]
        p.symlink_to(self.dir/"missing")
        with self.assertRaises(Error): self.store.state()

    def test_check_changed_database(self):
        self.initialize()
        def runner(cmd,c):
            if cmd=="--check":
                (self.dir/M["BASE"]).write_bytes(b"tamper")
            return 0
        self.cycle.runner=runner
        with self.assertRaises(Error): self.cycle.run("check")

    def test_promotion_token_reuse(self):
        self.update()
        token=self.store.prepare_promotion()
        self.store.promote(token)
        with self.assertRaises(Error): self.store.promote(token)

if __name__=="__main__":
    unittest.main(verbosity=2)
