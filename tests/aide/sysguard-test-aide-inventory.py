import os
from pathlib import Path
import tempfile
import runpy
import unittest
import json
import hashlib
import fcntl
import subprocess
import contextlib
import io
from unittest import mock

HERE=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(HERE/"usr/local/lib/sysguard/sysguard-aide-inventory.py"))
C=M["C"]
MANAGED=M["MANAGED"]
class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.owner=os.getuid()
        self.lock=self.root/"run/sysguard"
        self.lock.mkdir(parents=True,mode=0o700)
        self.write(self.lock/"sysguard.lock",b"")
        self.base=self.root/MANAGED.lstrip("/")
        self.base.mkdir(parents=True,mode=0o700)
    def write(self,path,data):
        path.write_bytes(data); path.chmod(0o600)
    def record(self,path,data):
        self.write(path,json.dumps(data).encode())
    def profile(self, name="test", baseline=True, candidate=False, external=False):
        d=self.base/name;d.mkdir(mode=0o700)
        conf=d/"lab.conf" if not external else self.root/"external.conf"
        real=MANAGED+"/"+name
        cpath="/"+str(conf.relative_to(self.root))
        raw=(f"database_in=file:{real}/aide.db\ndatabase_out=file:{real}/aide.db.out\n"
             f"database_new=file:{real}/aide.db.out\ngzip_dbout=no\nreport_url=stdout\n/fixture R\n").encode()
        self.write(conf,raw)
        c=C["parse_contract"](cpath,raw)
        bh=hashlib.sha256(b"baseline").hexdigest()
        if baseline:
            self.write(d/"aide.db",b"baseline")
            self.record(d/"aide.db.json",C["baseline_record"](c,bh))
        if candidate:
            self.write(d/"aide.db.out",b"candidate")
            ch=hashlib.sha256(b"candidate").hexdigest()
            self.record(d/"aide.db.out.json",C["candidate_record"](c,"update" if baseline else "init",bh if baseline else None,ch))
        return d,c
    def scan(self,name="test"):
        lock,items,rc=M["inventory"](str(self.root),self.owner)
        return lock,next((i for i in items if i["name"]==name),None),rc
    def status(self,want,rc=0):
        lock,item,actual=self.scan()
        self.assertEqual(lock,"LOCKED")
        self.assertEqual((item["status"],actual),(want,rc))
        return item
    def test_baseline(self):
        self.profile()
        i=self.status("BASELINE_VALID")
        self.assertEqual(i["baseline"]["bytes"],8)
    def test_external_config(self):
        self.profile(external=True)
        self.assertEqual(self.status("BASELINE_VALID")["config"],"/external.conf")
    def test_candidate(self):
        self.profile(candidate=True)
        self.status("CANDIDATE_PRESENT",10)
    def test_initial_candidate(self):
        self.profile(baseline=False,candidate=True)
        self.status("INITIAL_CANDIDATE",10)
    def test_empty(self):
        self.profile(baseline=False)
        self.status("UNATTESTED_DIRECTORY",10)
    def test_orphan(self):
        d,_=self.profile()
        (d/"aide.db.json").unlink()
        self.status("ORPHAN_DATA",1)
    def test_modified_db(self):
        d,_=self.profile()
        self.write(d/"aide.db",b"changed")
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_modified_config(self):
        d,_=self.profile()
        with (d/"lab.conf").open("ab") as f: f.write(b"#changed\n")
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_missing_config(self):
        d,_=self.profile()
        (d/"lab.conf").unlink()
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_journal(self):
        d,_=self.profile()
        self.write(d/".promotion.json",b"{}")
        self.status("JOURNAL_PENDING",1)
    def test_journal_symlink(self):
        d,_=self.profile()
        (d/".promotion.json").symlink_to("/nonexistent")
        self.status("JOURNAL_PENDING",1)
    def test_temp_record(self):
        d,_=self.profile()
        self.write(d/".record-123.tmp",b"x")
        self.status("INCOMPLETE_RECORD",1)
    def test_bad_directory(self):
        d,_=self.profile();d.chmod(0o755)
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_bad_db_mode(self):
        d,_=self.profile();(d/"aide.db").chmod(0o644)
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_symlink_db(self):
        d,_=self.profile()
        (d/"aide.db").rename(d/"other")
        (d/"aide.db").symlink_to(d/"other")
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_hardlink_db(self):
        d,_=self.profile()
        os.link(d/"aide.db",d/"other")
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_bad_json(self):
        d,_=self.profile()
        self.write(d/"aide.db.json",b'{"x":1,"x":2}')
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_record_other_profile(self):
        d,_=self.profile()
        d2,_=self.profile("other")
        self.write(d/"aide.db.json",(d2/"aide.db.json").read_bytes())
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_backup(self):
        d,c=self.profile()
        suffix="a"*32
        self.write(d/("aide.db.bak-"+suffix),b"old")
        self.record(d/("aide.db.json.bak-"+suffix),C["baseline_record"](c,hashlib.sha256(b"old").hexdigest()))
        self.assertEqual(self.status("BASELINE_VALID")["backup_count"],1)
    def test_orphan_backup(self):
        d,_=self.profile()
        self.write(d/("aide.db.bak-"+"a"*32),b"old")
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_invalid_name(self):
        (self.base/"BAD").mkdir()
        self.assertEqual(M["inventory"](str(self.root),self.owner)[2],1)
    def test_symlink_directory(self):
        (self.base/"test").symlink_to(self.root)
        self.status("INCONSISTENT_OR_UNVERIFIED",1)
    def test_busy(self):
        self.profile()
        with (self.lock/"sysguard.lock").open("rb") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(M["inventory"](str(self.root),self.owner),("BUSY",[],10))
    def test_missing_lock(self):
        self.profile();(self.lock/"sysguard.lock").unlink()
        self.assertEqual(self.scan()[::2],("UNSYNCHRONIZED",10))
        self.assertFalse((self.lock/"sysguard.lock").exists())
    def test_wrong_lock_mode(self):
        (self.lock/"sysguard.lock").chmod(0o644)
        self.assertEqual(M["inventory"](str(self.root),self.owner),("INVALID_LOCK",[],1))
    def test_legacy(self):
        d=self.root/"var/lib/sysguard/aide";d.mkdir(mode=0o700)
        conf=self.root/"usr/local/etc/sysguard";conf.mkdir(parents=True)
        self.write(conf/"aide-sysguard-v2.conf",b"legacy")
        self.write(d/"aide-custom-v2.db",b"legacy DB")
        self.assertEqual(self.scan("legacy")[1]["status"],"LEGACY_PRESENT_NON_ATTESTED")
    def test_no_writes(self):
        self.profile(candidate=True)
        before={str(p):(p.stat().st_mtime_ns,p.stat().st_ctime_ns,p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        self.scan()
        after={str(p):(p.stat().st_mtime_ns,p.stat().st_ctime_ns,p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before,after)
    def test_nonroot_message(self):
        output=io.StringIO()
        with mock.patch.object(M["os"],"geteuid",return_value=1000), \
             mock.patch.dict(M["main"].__globals__,{"inventory":mock.Mock(side_effect=AssertionError("accesso non consentito"))}), \
             contextlib.redirect_stdout(output):
            self.assertEqual(M["main"]([]),10)
        self.assertIn("UNVERIFIED_ACCESS",output.getvalue())
        self.assertIn("Rieseguire il comando come root",output.getvalue())
    def test_cli_invalid(self):
        dev=HERE/"usr/local/bin/sysguard-v2"
        r=subprocess.run(["/bin/bash",str(dev),"--list-aide-profiles","--not-valid"],capture_output=True)
        self.assertEqual(r.returncode,2)
    def test_help(self):
        dev=HERE/"usr/local/bin/sysguard-v2"
        r=subprocess.run(["/bin/bash",str(dev),"--help"],capture_output=True)
        self.assertIn(b"--list-aide-profiles",r.stdout)
    def test_completion(self):
        c=HERE/"usr/local/share/bash-completion/completions/sysguard-v2"
        r=subprocess.run(["/bin/bash","-c",'source "$1"; COMP_WORDS=(sysguard-v2 --list-aide-profiles --v); COMP_CWORD=2; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',"bash",str(c)],capture_output=True)
        self.assertEqual(r.stdout.strip(),b"--verbose")
if __name__=="__main__":
    unittest.main(verbosity=2)
