#!/usr/bin/python3
import concurrent.futures
import errno
import json
import os
from pathlib import Path
import runpy
import stat
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
P=runpy.run_path(str(HERE/"sysguard-report-publisher.py"))
Error=P["PublicationError"]

class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.fd=os.open(self.root,P["DIR_FLAGS"])
        self.addCleanup(os.close,self.fd)
        self.owner=os.geteuid()
        self.group=os.getegid()
        self.report=json.loads((HERE/"EXAMPLE-offline.json").read_text())
        self.plain=P["R"]["plain"](self.report).encode()
    def publish(self,dest="/report.txt"):
        return P["publish_at"](self.report,self.fd,self.owner,self.group,dest)
    def clean(self):
        self.assertEqual(list(self.root.rglob(".sysguard-report-*.tmp")),[])
    def preflight(self,dest="/report.txt"):
        return P["preflight_at"](self.fd,self.owner,self.group,dest)
    def test_preflight_valid_no_write(self):
        self.preflight()
        self.assertEqual(list(self.root.iterdir()),[])
    def test_preflight_existing_entries(self):
        for kind in ("file","directory","symlink","dangling","hardlink"):
            with self.subTest(kind=kind):
                target=self.root/kind
                if kind=="file": target.write_text("original")
                elif kind=="directory": target.mkdir()
                elif kind=="symlink": target.symlink_to("file")
                elif kind=="dangling": target.symlink_to("missing")
                else: os.link(self.root/"file",target)
                with self.assertRaisesRegex(Error,"gia esistente"):
                    self.preflight("/"+kind)
        self.assertEqual((self.root/"file").read_text(),"original")
        self.assertEqual((self.root/"file").stat().st_nlink,2)
        self.clean()
    def test_preflight_invalid_paths(self):
        for path in ("relative","/","/a/../report","/a//report","/report\n.txt"):
            with self.subTest(path=path),self.assertRaises(Error):
                self.preflight(path)
    def test_preflight_missing_parent(self):
        with self.assertRaises(Error): self.preflight("/missing/report.txt")
        self.assertFalse((self.root/"missing").exists())
    def test_preflight_parent_symlink(self):
        (self.root/"real").mkdir()
        (self.root/"alias").symlink_to("real",target_is_directory=True)
        with self.assertRaises(Error): self.preflight("/alias/report.txt")
        self.assertEqual(list((self.root/"real").iterdir()),[])
    def test_preflight_untrusted_parent(self):
        (self.root/"unsafe").mkdir(); (self.root/"unsafe").chmod(0o777)
        with self.assertRaises(Error): self.preflight("/unsafe/report.txt")
    def test_preflight_denied_effective_access(self):
        with patch.object(os,"access",return_value=False):
            with self.assertRaisesRegex(Error,"non scrivibile"): self.preflight()
        self.assertEqual(list(self.root.iterdir()),[])
    def test_preflight_managed_missing_suffix(self):
        self.managed_parent()
        self.preflight(None)
        self.assertFalse((self.root/"var/log/sysguard").exists())
    def test_preflight_managed_insecure(self):
        self.managed_parent()
        p=self.root/"var/log/sysguard/reports"; p.mkdir(parents=True); p.chmod(0o755)
        with self.assertRaises(Error): self.preflight(None)
        self.assertEqual(stat.S_IMODE(p.stat().st_mode),0o755)
    def test_preflight_collision_after_check(self):
        self.preflight()
        (self.root/"report.txt").write_text("late")
        with self.assertRaisesRegex(Error,"gia esistente"): self.publish()
        self.assertEqual((self.root/"report.txt").read_text(),"late")
        self.clean()
    def test_exact_content(self):
        self.assertEqual(self.publish(),"/report.txt")
        self.assertEqual((self.root/"report.txt").read_bytes(),self.plain)
        self.clean()
    def test_permission_and_owner(self):
        self.publish()
        s=(self.root/"report.txt").stat()
        self.assertEqual((stat.S_IMODE(s.st_mode),s.st_uid,s.st_gid,s.st_nlink),(0o600,self.owner,self.group,1))
    def test_no_ansi(self):
        self.publish()
        self.assertNotIn(b"\x1b",(self.root/"report.txt").read_bytes())
    def test_existing_file(self):
        target=self.root/"report.txt"; target.write_text("original")
        with self.assertRaises(Error): self.publish()
        self.assertEqual(target.read_text(),"original")
        self.clean()
    def test_existing_symlink(self):
        original=self.root/"original"; original.write_text("original")
        target=self.root/"report.txt"; target.symlink_to(original)
        with self.assertRaises(Error): self.publish()
        self.assertTrue(target.is_symlink())
        self.assertEqual(original.read_text(),"original")
        self.clean()
    def test_existing_dangling_symlink(self):
        target=self.root/"report.txt"; target.symlink_to("missing")
        with self.assertRaises(Error): self.publish()
        self.assertTrue(target.is_symlink())
        self.assertFalse((self.root/"missing").exists())
        self.clean()
    def test_existing_hardlink(self):
        original=self.root/"original"; original.write_text("original")
        os.link(original,self.root/"report.txt")
        with self.assertRaises(Error): self.publish()
        self.assertEqual(original.read_text(),"original")
        self.assertEqual(original.stat().st_nlink,2)
        self.clean()
    def test_existing_directory(self):
        (self.root/"report.txt").mkdir()
        with self.assertRaises(Error): self.publish()
        self.assertTrue((self.root/"report.txt").is_dir())
        self.clean()
    def test_parent_symlink(self):
        (self.root/"real").mkdir()
        (self.root/"alias").symlink_to("real",target_is_directory=True)
        with self.assertRaises(Error): self.publish("/alias/report.txt")
        self.assertEqual(list((self.root/"real").iterdir()),[])
    def test_nested_symlink(self):
        real=self.root/"real"; real.mkdir()
        (self.root/"a").mkdir()
        (self.root/"a"/"b").symlink_to(real,target_is_directory=True)
        with self.assertRaises(Error): self.publish("/a/b/report.txt")
        self.assertEqual(list(real.iterdir()),[])
    def test_writable_parent(self):
        p=self.root/"unsafe"; p.mkdir(); p.chmod(0o777)
        with self.assertRaises(Error): self.publish("/unsafe/report.txt")
        self.assertEqual(list(p.iterdir()),[])
    def test_non_owned_parent(self):
        with self.assertRaises(Error): P["publish_at"](self.report,self.fd,self.owner+1,self.group,"/report.txt")
    def test_missing_explicit_directory(self):
        with self.assertRaises(Error): self.publish("/missing/report.txt")
        self.assertFalse((self.root/"missing").exists())
    def test_invalid_paths(self):
        for path in ("relative","/","/a/../report","/a//report","/a/./report","/report\n.txt","/report\x1b.txt","/"+"a"*256):
            with self.subTest(path=path),self.assertRaises(Error): self.publish(path)
        self.assertEqual(list(self.root.iterdir()),[])
    def test_spaces(self):
        self.assertEqual(self.publish("/report con spazi.txt"),"/report con spazi.txt")
    def managed_parent(self):
        (self.root/"var"/"log").mkdir(parents=True)
    def test_managed_default(self):
        self.managed_parent()
        path=self.publish(None)
        dst=self.root/path.lstrip("/")
        self.assertTrue(dst.name.startswith("sysguard-AuditLab-20261220T150000Z-"))
        self.assertEqual(dst.read_bytes(),self.plain)
        self.assertEqual(stat.S_IMODE(dst.parent.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE(dst.parent.parent.stat().st_mode),0o700)
        self.clean()
    def test_managed_default_no_overwrite(self):
        self.managed_parent()
        path=self.publish(None)
        with self.assertRaises(Error): self.publish(None)
        self.assertEqual((self.root/path.lstrip("/")).read_bytes(),self.plain)
        self.clean()
    def test_managed_insecure_existing(self):
        self.managed_parent()
        dst=self.root/"var/log/sysguard/reports"; dst.mkdir(parents=True); dst.chmod(0o755)
        with self.assertRaises(Error): self.publish(None)
        self.assertEqual(stat.S_IMODE(dst.stat().st_mode),0o755)
    def test_managed_symlink(self):
        self.managed_parent()
        (self.root/"elsewhere").mkdir()
        (self.root/"var/log/sysguard").symlink_to(self.root/"elsewhere")
        with self.assertRaises(Error): self.publish(None)
        self.assertEqual(list((self.root/"elsewhere").iterdir()),[])
    def test_host_sanitized(self):
        self.report["host"]="../../Net Force"
        self.managed_parent()
        path=self.publish(None)
        self.assertTrue(Path(path).name.startswith("sysguard-Net_Force-"))
        self.assertEqual(Path(path).parent,Path("/var/log/sysguard/reports"))
    def test_snapshot_invalid(self):
        self.report["summary"]["exit_code"]=0
        with self.assertRaises(P["R"]["ContractError"]): self.publish()
        self.assertEqual(list(self.root.iterdir()),[])
    def test_race_no_overwrite(self):
        def worker(n):
            try:
                P["atomic_publish"](self.fd,"report.txt",str(n).encode()*100,self.owner,self.group)
                return n
            except Error:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes=list(pool.map(worker,range(8)))
        winners=[x for x in outcomes if x is not None]
        self.assertEqual(len(winners),1)
        self.assertEqual((self.root/"report.txt").read_bytes(),str(winners[0]).encode()*100)
        self.clean()
    def test_disk_full(self):
        real=os.write
        count=0
        def fail(fd,data):
            nonlocal count
            count+=1
            if count==1: return real(fd,data[:8])
            raise OSError(errno.ENOSPC,"simulated")
        with patch.object(os,"write",side_effect=fail),self.assertRaises(Error): self.publish()
        self.assertFalse((self.root/"report.txt").exists())
        self.clean()
    def test_file_fsync_error(self):
        with patch.object(os,"fsync",side_effect=OSError(errno.EIO,"simulated")),self.assertRaises(Error) as caught: self.publish()
        self.assertFalse((self.root/"report.txt").exists())
        self.assertTrue(caught.exception.uncertain)
        self.clean()
    def test_link_error(self):
        with patch.object(os,"link",side_effect=OSError(errno.EOPNOTSUPP,"simulated")),self.assertRaises(Error): self.publish()
        self.assertFalse((self.root/"report.txt").exists())
        self.clean()
    def test_directory_fsync_rollback(self):
        real=os.fsync
        calls=0
        def fail_once(fd):
            nonlocal calls
            calls+=1
            if calls==2: raise OSError(errno.EIO,"simulated")
            return real(fd)
        with patch.object(os,"fsync",side_effect=fail_once),self.assertRaises(Error) as caught: self.publish()
        self.assertFalse(caught.exception.uncertain)
        self.assertFalse((self.root/"report.txt").exists())
        self.clean()
    def test_rollback_uncertain(self):
        real_fsync=os.fsync
        real_unlink=os.unlink
        calls=0
        def fail_fsync(fd):
            nonlocal calls
            calls+=1
            if calls==2: raise OSError(errno.EIO,"simulated")
            return real_fsync(fd)
        def fail_unlink(path,*args,**kwargs):
            if path=="report.txt": raise OSError(errno.EIO,"simulated")
            return real_unlink(path,*args,**kwargs)
        with patch.object(os,"fsync",side_effect=fail_fsync),patch.object(os,"unlink",side_effect=fail_unlink),self.assertRaises(Error) as caught: self.publish()
        self.assertTrue(caught.exception.uncertain)
        self.assertEqual((self.root/"report.txt").read_bytes(),self.plain)
        self.clean()
    def test_size_bound(self):
        with self.assertRaises(Error): P["atomic_publish"](self.fd,"report.txt",b"x"*(P["MAX_BYTES"]+1),self.owner,self.group)
        self.assertFalse((self.root/"report.txt").exists())

if __name__=="__main__":
    unittest.main(verbosity=2)
