from pathlib import Path
import json,os,runpy,shutil,tempfile,unittest
HERE=Path(__file__).resolve().parent
M=runpy.run_path(str(HERE/"deploy-v241.py"))
NEW=M["NEW"]; OLD=M["OLD"]; Tx=M["Transaction"]; Refused=M["Refused"]
UID=os.geteuid(); GID=os.getegid()
class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        home=Path(self.tmp.name); self.root=home/"root"; self.root.mkdir(); self.stage=home/"stage"; self.stage.mkdir()
        oldsrc=HERE.parent.parent/"sysguard-v2.4-release"; newsrc=HERE.parent
        backup=self.stage/"deploy-backup"; backup.mkdir()
        self.old={}
        for rel in NEW:
            dst=self.root/rel; dst.parent.mkdir(parents=True,exist_ok=True)
            new=self.stage/"new"/rel; new.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(newsrc/rel,new)
            if rel in OLD:
                shutil.copyfile(oldsrc/rel,dst); dst.chmod(0o751 if "bin/sysguard-v2" in rel else int(OLD[rel][0],8))
                os.setxattr(dst,"user.sysguard-lab",b"old")
                target=backup/"files"/rel; target.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(dst,target)
                self.old[rel]=M["meta"](dst,UID,GID)
            else: self.old[rel]=None
        (backup/"inventory.json").write_text(json.dumps(self.old))
    def tx(self): return Tx(self.root,self.stage,UID,GID)
    def test_prepare(self):
        shutil.rmtree(self.stage/"deploy-backup")
        for rel in ("usr/local/lib/sysguard/lynis-validator.awk","usr/local/etc/sysguard/aide-sysguard-v2.conf","usr/local/etc/sysguard/debsecan.whitelist","var/lib/sysguard/aide/aide-custom-v2.db"):
            dst=self.root/rel; dst.parent.mkdir(parents=True,exist_ok=True)
            if rel.endswith(".awk"): shutil.copyfile(HERE.parent/"lynis-validator.awk",dst)
            else: dst.write_text("fixture")
        M["prepare"](self.root,self.stage,UID,GID)
        self.tx().require_old()
        self.tx().upgrade(); self.tx().rollback(); self.tx().require_old()
    def test_full(self):
        self.tx().upgrade(); self.tx().verify_installed(); self.tx().rollback(); self.tx().require_old()
    def fault(self,when):
        def stop(point,rel):
            if point==when and rel==list(NEW)[3]: raise RuntimeError("controlled")
        with self.assertRaises(RuntimeError): self.tx().upgrade(stop)
        self.tx().rollback(); self.tx().require_old()
    def test_before(self): self.fault("before")
    def test_after(self): self.fault("after")
    def test_tamper(self):
        t=self.tx(); t.upgrade()
        (self.root/list(NEW)[3]).write_bytes(b"changed")
        with self.assertRaises(Refused): self.tx().rollback()
    def test_backup_tamper(self):
        t=self.tx(); t.upgrade()
        (self.stage/"deploy-backup/files"/next(iter(OLD))).write_bytes(b"changed")
        with self.assertRaises(Refused): self.tx()
    def test_duplicate(self):
        self.tx().upgrade()
        with self.assertRaises(Refused): self.tx().upgrade()
    def test_old_changed(self):
        (self.root/next(iter(OLD))).write_bytes(b"changed")
        with self.assertRaises(Refused): self.tx().upgrade()
    def test_unexpected_new(self):
        p=next(x for x in NEW if x not in OLD); (self.root/p).write_bytes(b"other")
        with self.assertRaises(Refused): self.tx().upgrade()
if __name__=="__main__": unittest.main(verbosity=2)
