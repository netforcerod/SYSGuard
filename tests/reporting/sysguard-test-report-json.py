#!/usr/bin/python3
import copy
import json
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
H=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-report-publish-cli.py"))
P=H["P"]; R=H["R"]
def fixture(name):
    report=json.loads((ROOT/"tests/reporting/lab"/("EXAMPLE-"+name+".json")).read_text())
    rc=report["summary"]["exit_code"]
    return H["finalize"](report,rc,rc,"OK","OK")

class Formats(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.fd=os.open(self.root,P["DIR_FLAGS"])
        self.addCleanup(os.close,self.fd)
    def publish(self,report,fmt,destination=None):
        path=P["publish_at"](report,self.fd,os.geteuid(),os.getegid(),destination,fmt=fmt)
        return self.root/path.lstrip("/")
    def test_roundtrip_all_scenarios(self):
        for name in ("offline","online","error"):
            r=fixture(name)
            raw=P["serialize"](r,"json")
            self.assertEqual(json.loads(raw),r)
            self.assertNotIn(b"\x1b",raw)
            self.assertTrue(raw.endswith(b"\n"))
    def test_same_snapshot_txt_json(self):
        for name in ("offline","online","error"):
            r=fixture(name)
            j=self.publish(r,"json",f"/{name}.json")
            t=self.publish(r,"txt",f"/{name}.txt")
            self.assertEqual(R["plain"](json.loads(j.read_bytes())),t.read_text())
            self.assertEqual(t.read_bytes(),P["serialize"](r,"txt"))
    def test_unicode(self):
        r=fixture("offline"); r["host"]="AuditLab città"
        raw=P["serialize"](r,"json")
        self.assertIn("città".encode(),raw)
        self.assertEqual(json.loads(raw),r)
    def test_null_not_zero(self):
        r=fixture("offline"); r["records"][2]["metrics"]["hardening_index"]=None
        self.assertIsNone(json.loads(P["serialize"](r,"json"))["records"][2]["metrics"]["hardening_index"])
    def test_alignment(self):
        for name in ("offline","online","error"):
            rows=[line for _,line in R["lines"](fixture(name)) if line.startswith(("Controlli OK","Avvisi ","Errori ","Moduli saltati","Procedure di scansione")) and " : " in line]
            self.assertEqual(len(rows),6)
            self.assertEqual(len({line.index(":") for line in rows}),1)
    def test_default_extension(self):
        (self.root/"var/log").mkdir(parents=True)
        r=fixture("offline")
        for fmt in ("txt","json"):
            path=self.publish(r,fmt)
            self.assertEqual(path.suffix,"."+fmt)
            self.assertEqual(path.parent,self.root/"var/log/sysguard/reports")
    def test_explicit_name_literal(self):
        path=self.publish(fixture("offline"),"json","/custom-name")
        self.assertEqual(path.name,"custom-name")
        self.assertEqual(json.loads(path.read_bytes()),fixture("offline"))
    def test_metadata(self):
        path=self.publish(fixture("online"),"json","/private.json")
        st=path.stat()
        self.assertEqual((stat.S_IMODE(st.st_mode),st.st_uid,st.st_gid,st.st_nlink),(0o600,os.geteuid(),os.getegid(),1))
    def test_collision(self):
        p=self.root/"x.json"; p.write_bytes(b"old")
        with self.assertRaises(P["PublicationError"]): self.publish(fixture("offline"),"json","/x.json")
        self.assertEqual(p.read_bytes(),b"old")
        self.assertEqual(list(self.root.glob(".sysguard-*.tmp")),[])
    def test_symlink(self):
        target=self.root/"target"; target.write_text("original")
        (self.root/"x.json").symlink_to(target)
        with self.assertRaises(P["PublicationError"]): self.publish(fixture("offline"),"json","/x.json")
        self.assertEqual(target.read_text(),"original")
    def test_tampering(self):
        r=fixture("online"); r["summary"]["exit_code"]=0
        with self.assertRaises(ValueError): self.publish(r,"json","/x.json")
        self.assertEqual(list(self.root.iterdir()),[])
    def test_invalid_format(self):
        with self.assertRaises(P["PublicationError"]): self.publish(fixture("offline"),"xml","/x")
        self.assertEqual(list(self.root.iterdir()),[])
    def test_no_mutation(self):
        r=fixture("online"); old=copy.deepcopy(r)
        P["serialize"](r,"json"); P["serialize"](r,"txt")
        self.assertEqual(r,old)
if __name__=="__main__":
    unittest.main(verbosity=2)
