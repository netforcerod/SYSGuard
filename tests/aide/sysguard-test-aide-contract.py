from pathlib import Path
import runpy
import unittest

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-aide-contract.py"))
parse=M["parse_contract"]
Error=M["ContractError"]
CONFIG="/usr/local/etc/sysguard/audit-web.conf"
BASE="/var/lib/sysguard/aide-profiles/web/aide.db"
OUT=BASE+".out"
TEXT=f"database_in=file:{BASE}\ndatabase_out=file:{OUT}\ndatabase_new=file:{OUT}\ngzip_dbout=no\nreport_url=stdout\nRULE=R+sha256\n/etc RULE\n!/etc/mtab\n"
BASEHASH="a"*64
CANDHASH="b"*64

class ContractTests(unittest.TestCase):
    def contract(self,text=TEXT,path=CONFIG):
        return parse(path,text.encode("ascii"))
    def test_valid(self):
        c=self.contract()
        self.assertEqual((c.profile,c.baseline,c.candidate),("web",BASE,OUT))
        self.assertEqual(len(c.config_sha256),64)
    def test_fingerprint_changes(self):
        self.assertNotEqual(self.contract().config_sha256,self.contract(TEXT+"# comment\n").config_sha256)
    def test_legacy_rejected(self):
        with self.assertRaises(Error): self.contract(path=M["LEGACY"])
    def test_missing_database_keys(self):
        for line in TEXT.splitlines()[:5]:
            with self.subTest(line=line),self.assertRaises(Error):
                self.contract(TEXT.replace(line+"\n",""))
    def test_duplicates(self):
        for line in TEXT.splitlines()[:5]:
            with self.subTest(line=line),self.assertRaises(Error): self.contract(TEXT+line+"\n")
    def test_native_alias_rejected(self):
        with self.assertRaises(Error): self.contract(TEXT.replace("database_in=","database="))
    def test_remote_and_noncanonical(self):
        for prefix in ("http:","gzip:","stdin:","file:/../"):
            with self.subTest(prefix=prefix),self.assertRaises(Error):
                self.contract(TEXT.replace("file:"+BASE,prefix+BASE))
    def test_outside_managed_area(self):
        for base in ("/var/lib/sysguard/aide/aide-custom-v2.db","/var/lib/aide/aide.db","/tmp/aide.db"):
            with self.subTest(base=base),self.assertRaises(Error): self.contract(TEXT.replace(BASE,base))
    def test_mismatched_paths(self):
        for value in (BASE,BASE+".other",OUT+"/x"):
            with self.subTest(value=value),self.assertRaises(Error): self.contract(TEXT.replace("database_new=file:"+OUT,"database_new=file:"+value))
    def test_unsafe_configuration_features(self):
        for line in ("@@include /etc/aide/test.conf","@@x_include /etc/test","@@define DB /tmp","root_prefix=/tmp","report_url=file:/tmp/out","database_in=file:/tmp/test","/etc R # comment","@@ifhost test","database_attrs=sha256","/etc R\\"):
            with self.subTest(line=line),self.assertRaises(Error): self.contract(TEXT+line+"\n")
    def test_invalid_bytes(self):
        for raw in (b"",b"\x00",b"\xff",TEXT.replace("\n","\r\n").encode(),b"x"*65537):
            with self.subTest(size=len(raw)),self.assertRaises(Error): parse(CONFIG,raw)
    def test_bad_config_path(self):
        for p in ("/etc/../test.conf","/etc/test.txt","relative.conf","/etc/a b.conf"):
            with self.subTest(path=p),self.assertRaises(Error): self.contract(path=p)
    def test_init_candidate(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        M["verify_candidate"](c,rec,None,CANDHASH)
    def test_update_candidate(self):
        c=self.contract()
        base=M["baseline_record"](c,BASEHASH)
        rec=M["candidate_record"](c,"update",BASEHASH,CANDHASH)
        M["verify_candidate"](c,rec,BASEHASH,CANDHASH,base)
    def test_wrong_profile(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        other=self.contract(TEXT.replace("/web/","/db/"),"/etc/db.conf")
        with self.assertRaises(Error): M["verify_candidate"](other,rec,None,CANDHASH)
    def test_config_modified_or_moved(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        for other in (self.contract(TEXT+"# changed\n"),self.contract(path="/etc/other.conf")):
            with self.assertRaises(Error): M["verify_candidate"](other,rec,None,CANDHASH)
    def test_candidate_changed(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        with self.assertRaises(Error): M["verify_candidate"](c,rec,None,"c"*64)
    def test_baseline_changed(self):
        c=self.contract()
        base=M["baseline_record"](c,BASEHASH)
        rec=M["candidate_record"](c,"update",BASEHASH,CANDHASH)
        with self.assertRaises(Error): M["verify_candidate"](c,rec,"c"*64,CANDHASH,base)
    def test_missing_baseline_record(self):
        c=self.contract()
        rec=M["candidate_record"](c,"update",BASEHASH,CANDHASH)
        with self.assertRaises(Error): M["verify_candidate"](c,rec,BASEHASH,CANDHASH,None)
    def test_init_after_baseline_appears(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        with self.assertRaises(Error): M["verify_candidate"](c,rec,BASEHASH,CANDHASH,M["baseline_record"](c,BASEHASH))
    def test_metadata_strict(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        for m in (None,dict(rec,schema=True),dict(rec,extra=1),dict(rec,operation="update")):
            with self.assertRaises(Error): M["verify_candidate"](c,m,None,CANDHASH)
    def test_invalid_digests(self):
        c=self.contract()
        for h in ("A"*64,"a"*63,None):
            with self.assertRaises(Error): M["baseline_record"](c,h)
    def test_orphan_baseline_metadata(self):
        c=self.contract()
        rec=M["candidate_record"](c,"init",None,CANDHASH)
        with self.assertRaises(Error): M["verify_candidate"](c,rec,None,CANDHASH,M["baseline_record"](c,BASEHASH))

if __name__=="__main__":
    unittest.main(verbosity=2)
