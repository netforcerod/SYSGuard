import os
from pathlib import Path
import runpy
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-aide-store.py"))
Store=M["Store"]
Error=M["Error"]
C=M["C"]
FAIL=(Error,M["P"]["TrustError"],OSError)

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.config="/etc/test.conf"
        self.cfg=self.root/"etc/test.conf"
        self.cfg.parent.mkdir(mode=0o700)
        self.dir=self.root/"var/lib/sysguard/aide-profiles/test"
        self.dir.mkdir(parents=True,mode=0o700)
        self.dir.parent.chmod(0o700)
        self.cfg.write_text("database_in=file:/var/lib/sysguard/aide-profiles/test/aide.db\ndatabase_out=file:/var/lib/sysguard/aide-profiles/test/aide.db.out\ndatabase_new=file:/var/lib/sysguard/aide-profiles/test/aide.db.out\ngzip_dbout=no\nreport_url=stdout\n/etc R\n")
        self.cfg.chmod(0o600)
        self.store=Store(self.config,root=str(self.root),owner=os.getuid())

    def write(self,name,data):
        p=self.dir/name
        p.write_bytes(data)
        p.chmod(0o600)
        return p

    def baseline(self,data=b"baseline"):
        self.write(M["BASE"],data)
        c=self.store.contract()
        with self.store.directory(c) as fd:
            digest=self.store.read(fd,M["BASE"])
            self.store.publish(fd,M["BASE_META"],C["baseline_record"](c,digest))
        return digest

    def generate(self,operation="init",rc=0):
        token=self.store.prepare_generation(operation)
        self.write(M["OUT"],b"candidate")
        self.store.seal_candidate(token,rc)

    def test_empty(self):
        self.assertEqual(self.store.state()[1:],(None,None))
    def test_init(self):
        self.generate()
        _,b,c=self.store.state()
        self.assertIsNone(b); self.assertIsNotNone(c)
        self.assertEqual((self.dir/M["OUT_META"]).stat().st_mode & 0o777,0o600)
        self.assertEqual(len(list(self.dir.iterdir())),2)
    def test_update(self):
        old=self.baseline()
        self.generate("update",4)
        self.assertEqual(self.store.state()[1],old)
    def test_init_existing_baseline(self):
        self.baseline()
        with self.assertRaises(Error): self.store.prepare_generation("init")
    def test_update_without_baseline(self):
        with self.assertRaises(Error): self.store.prepare_generation("update")
    def test_existing_candidate(self):
        self.generate()
        with self.assertRaises(Error): self.store.prepare_generation("init")
    def test_orphan_candidate(self):
        self.write(M["OUT"],b"orphan")
        with self.assertRaises(Error): self.store.state()
    def test_orphan_metadata(self):
        self.write(M["OUT_META"],b"{}")
        with self.assertRaises(Error): self.store.state()
    def test_orphan_baseline(self):
        self.write(M["BASE"],b"untrusted")
        with self.assertRaises(Error): self.store.state()
    def test_orphan_baseline_metadata(self):
        self.write(M["BASE_META"],b"{}")
        with self.assertRaises(Error): self.store.state()
    def test_candidate_changed(self):
        self.generate()
        self.write(M["OUT"],b"changed")
        with self.assertRaises(Error): self.store.state()
    def test_baseline_changed(self):
        self.baseline()
        self.write(M["BASE"],b"changed")
        with self.assertRaises(Error): self.store.state()
    def test_profile_changed(self):
        self.generate()
        with self.cfg.open("a") as f: f.write("# changed\n")
        with self.assertRaises(Error): self.store.state()
    def test_changed_during_generation(self):
        token=self.store.prepare_generation("init")
        with self.cfg.open("a") as f: f.write("# changed\n")
        self.write(M["OUT"],b"candidate")
        with self.assertRaises(Error): self.store.seal_candidate(token,0)
        self.assertFalse((self.dir/M["OUT_META"]).exists())
    def test_changed_baseline_during_generation(self):
        self.baseline()
        token=self.store.prepare_generation("update")
        self.write(M["BASE"],b"changed")
        self.write(M["OUT"],b"candidate")
        with self.assertRaises(Error): self.store.seal_candidate(token,4)
    def test_native_error(self):
        token=self.store.prepare_generation("init")
        self.write(M["OUT"],b"candidate")
        with self.assertRaises(Error): self.store.seal_candidate(token,1)
        self.assertFalse((self.dir/M["OUT_META"]).exists())
    def test_missing_candidate(self):
        token=self.store.prepare_generation("init")
        with self.assertRaises(OSError): self.store.seal_candidate(token,0)
    def test_token_reuse(self):
        token=self.store.prepare_generation("init")
        self.write(M["OUT"],b"candidate")
        self.store.seal_candidate(token,0)
        with self.assertRaises(Error): self.store.seal_candidate(token,0)
    def test_bad_directory(self):
        for d in (self.dir.parent,self.dir):
            d.chmod(0o755)
            with self.assertRaises(Error): self.store.state()
            d.chmod(0o700)
    def test_symlink_directory(self):
        other=self.dir.with_name("other")
        self.dir.rename(other)
        self.dir.symlink_to(other,target_is_directory=True)
        with self.assertRaises(FAIL): self.store.state()
    def test_bad_database_permissions(self):
        self.generate()
        (self.dir/M["OUT"]).chmod(0o644)
        with self.assertRaises(Error): self.store.state()
    def test_link_database(self):
        self.generate()
        os.link(self.dir/M["OUT"],self.dir/"hard")
        with self.assertRaises(FAIL): self.store.state()
    def test_symlink_metadata(self):
        self.generate()
        p=self.dir/M["OUT_META"]
        p.rename(self.dir/"other.json")
        p.symlink_to(self.dir/"other.json")
        with self.assertRaises(FAIL): self.store.state()
    def test_duplicate_json(self):
        self.generate()
        self.write(M["OUT_META"],b'{"schema":1,"schema":1}')
        with self.assertRaises(Error): self.store.state()
    def test_bad_json(self):
        self.generate()
        self.write(M["OUT_META"],b"not json")
        with self.assertRaises(Error): self.store.state()
    def test_publish_no_replace(self):
        self.generate()
        c=self.store.contract()
        p=self.dir/M["OUT_META"]
        before=p.read_bytes()
        with self.store.directory(c) as fd:
            with self.assertRaises(Error): self.store.publish(fd,M["OUT_META"],{})
        self.assertEqual(p.read_bytes(),before)
    def test_config_symlink(self):
        other=self.cfg.with_name("other.conf")
        self.cfg.rename(other)
        self.cfg.symlink_to(other)
        with self.assertRaises(FAIL): self.store.state()

if __name__=="__main__":
    unittest.main(verbosity=2)
