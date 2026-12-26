"""Probe mechanics with synthetic subprocess and filesystem evidence."""
import errno
import os
from pathlib import Path
import runpy
import subprocess
import ssl
import tempfile
import unittest
from unittest.mock import patch, Mock

P=runpy.run_path(str(Path(__file__).resolve().parents[2]/"usr/local/lib/sysguard"/"sysguard-dependency-probe.py"))
D=P["D"]
inspect=P["inspect"]
D12=("debian","12","bookworm")
U22=("ubuntu","22.04","jammy")
def response(rc=0,out=""):
    return subprocess.CompletedProcess([],rc,out,"")
def run_result(rc=0,out=""):
    return lambda args:response(rc,out)
def no_owner(path,run):
    return None
def known_owner(path,run):
    return ("test","1.0")
def available(path):
    return "PRESENT"

class Probes(unittest.TestCase):
    def test_real_paths(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            self.assertEqual(P["path_state"](base/"missing"),"MISSING")
            self.assertEqual(P["path_state"](base),"INVALID")
            f=base/"file"; f.write_text("test")
            self.assertEqual(P["path_state"](f),"INVALID")
            f.chmod(0o700)
            self.assertEqual(f.stat().st_mode & 0o777, 0o700)
            # X_OK also depends on the mount and access policy, not only mode.
            expected = "PRESENT" if os.access(f, os.X_OK) else "INVALID"
            self.assertEqual(P["path_state"](f),expected)
            link=base/"link"; link.symlink_to(f)
            self.assertEqual(P["path_state"](link),expected)
            f.unlink()
            self.assertEqual(P["path_state"](link),"INVALID")
            link.unlink(); link.symlink_to(link)
            self.assertEqual(P["path_state"](link),"INVALID")

    def test_executable_mode_access_policy(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"file"; f.write_text("test"); f.chmod(0o700)
            with patch("os.access",return_value=False):
                self.assertEqual(P["path_state"](f),"INVALID")
            with patch("os.access",return_value=True):
                self.assertEqual(P["path_state"](f),"PRESENT")

    def test_access_denied(self):
        with patch("os.lstat",side_effect=PermissionError(errno.EACCES,"denied")):
            self.assertEqual(P["path_state"]("/usr/bin/aide"),"UNVERIFIED")

    def test_primary_alternate(self):
        seen=[]
        def probe(path):
            seen.append(path)
            return "MISSING" if len(seen)==1 else "PRESENT"
        e=inspect(D["SCANNERS"]["aide"],probe,run_result(),known_owner)
        self.assertEqual(e.paths,("/usr/sbin/aide",))
        self.assertEqual(e.state,"AVAILABLE")

    def test_invalid_primary_no_fallback(self):
        seen=[]
        def probe(path):
            seen.append(path); return "INVALID"
        e=inspect(D["SCANNERS"]["aide"],probe,run_result(),known_owner)
        self.assertEqual(e.state,"INVALID")
        self.assertEqual(seen,["/usr/bin/aide"])

    def test_unknown_primary_no_fallback(self):
        seen=[]
        def probe(path):
            seen.append(path); return "UNVERIFIED"
        self.assertEqual(inspect(D["SCANNERS"]["aide"],probe).state,"UNVERIFIED")
        self.assertEqual(len(seen),1)

    def test_all_missing(self):
        e=inspect(D["SCANNERS"]["aide"],lambda p:"MISSING")
        self.assertEqual((e.state,e.metadata),("MISSING","NOT_CHECKED"))

    def test_present_metadata_unknown(self):
        e=inspect(D["SCANNERS"]["aide"],available,run_result(),no_owner)
        self.assertEqual((e.state,e.runtime,e.metadata),("VERSION_UNKNOWN","PRESENT","UNVERIFIED"))

    def test_all_management_commands_required(self):
        e=inspect(D["MANAGEMENT"][1],lambda p:"MISSING" if p.endswith("apt-get") else "PRESENT")
        self.assertEqual(e.state,"MISSING")

    def test_coreutils_all_required(self):
        e=inspect(D["CORE"][2],lambda p:"MISSING" if p.endswith("readlink") else "PRESENT")
        self.assertEqual(e.state,"MISSING")

    def test_owner_exact(self):
        self.assertEqual(P["owner"]("/usr/bin/oscap",run_result(out="libopenscap8:amd64: /usr/bin/oscap\n")),
                         "libopenscap8:amd64")

    def test_owner_untrusted(self):
        for out in ("foo: /other\n","foo: /usr/bin/oscap\nbar: /usr/bin/oscap\n",
                    "foo;evil: /usr/bin/oscap\n",""):
            self.assertIsNone(P["owner"]("/usr/bin/oscap",run_result(out=out)))

    def test_version_installed(self):
        for status in ("ii ","hi "):
            self.assertEqual(P["version"]("bash",run_result(out=status+"\t5.2-1")),"5.2-1")

    def test_version_wrong(self):
        for output in ("rc \t1","iU \t1","ii \t","ii \t1\n2","ii \t1\x1b"):
            self.assertIsNone(P["version"]("bash",run_result(out=output)))

    def test_version_invalid_package_never_exec(self):
        self.assertIsNone(P["version"]("--help",lambda args:self.fail("executed")))

    def test_missing_dpkg_metadata(self):
        self.assertIsNone(P["owner"]("/usr/bin/aide",lambda args:None))
        self.assertIsNone(P["version"]("aide",run_result(1)))

    def test_symlink_real_owner(self):
        def run(args):
            if "-S" in args:
                return response(out="gawk: /usr/bin/gawk\n")
            return response(out="ii \t5.2")
        with patch("os.path.realpath",return_value="/usr/bin/gawk"),patch("os.path.samefile",return_value=False):
            self.assertEqual(P["owned_version"]("/usr/bin/awk",run),("gawk","5.2"))

    def test_usrmerge_owner(self):
        def run(args):
            if "-S" in args:
                return response(out="bash: /bin/bash\n") if args[-1]=="/bin/bash" else response(1)
            return response(out="ii \t5.2")
        with patch("os.path.realpath",return_value="/usr/bin/bash"),patch("os.path.samefile",return_value=True):
            self.assertEqual(P["owned_version"]("/bin/bash",run),("bash","5.2"))

    def test_conflicting_owner(self):
        def run(args):
            return response(out=("a" if args[-1].startswith("/usr") else "b")+": "+args[-1]+"\n")
        with patch("os.path.realpath",return_value="/usr/bin/bash"),patch("os.path.samefile",return_value=True):
            self.assertIsNone(P["owned_version"]("/bin/bash",run))

    def test_python_probe_outcomes(self):
        for rc,state in ((0,"PRESENT"),(3,"MISSING"),(4,"INVALID"),(1,"UNVERIFIED"),(-9,"UNVERIFIED")):
            self.assertEqual(P["python_check"]("python3-apt",run_result(rc)),state)

    def test_python_fixed_execution(self):
        def run(args):
            self.assertEqual(args[:4],["/usr/bin/python3","-I","-B","-c"])
            self.assertIn("import apt",args[4])
            return response()
        self.assertEqual(P["python_check"]("python3-apt",run),"PRESENT")

    def test_import_failure_not_masked_by_package(self):
        e=inspect(D["APT_PYTHON"],available,run_result(4),known_owner)
        self.assertEqual((e.state,e.metadata),("INVALID","NOT_CHECKED"))

    def test_module_metadata_separate(self):
        def run(args):
            return response(out="ii \t2.6") if args[0].endswith("dpkg-query") else response()
        e=inspect(D["APT_PYTHON"],available,run,known_owner)
        self.assertEqual(e.metadata,"CANDIDATE_INSTALLED")
        self.assertEqual(e.packages,(("python3-apt","2.6"),))

    def test_tls_no_ca(self):
        self.assertEqual(inspect(D["TLS"],available,run_result(4)).state,"INVALID")

    def _tls_probe(self, directory, *, eager=0, ca=1, digest=b"abcdef12", error=None):
        default=Mock()
        default.cert_store_stats.return_value={"x509_ca":eager}
        separate=Mock()
        separate.cert_store_stats.return_value={"x509_ca":ca}
        separate.load_verify_locations.side_effect=error
        paths=Mock(capath=str(directory) if directory is not None else None)
        with patch("ssl.create_default_context",return_value=default), \
                patch("ssl.get_default_verify_paths",return_value=paths), \
                patch("ssl.SSLContext",return_value=separate), \
                patch("subprocess.run",return_value=response(out=digest)) as command:
            with self.assertRaises(SystemExit) as result:
                exec(P["PY_CODE"]["tls-ca"],{})
            return result.exception.code,command

    def _indexed(self,d,name="abcdef12.0"):
        p=Path(d)/name
        p.write_bytes(b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n")
        return p

    def test_tls_eager_ca(self):
        rc,cmd=self._tls_probe(None,eager=1)
        self.assertEqual(rc,0)
        cmd.assert_not_called()

    def test_tls_no_default_path(self):
        self.assertEqual(self._tls_probe(None)[0],4)

    def test_tls_empty_capath(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self._tls_probe(d)[0],4)

    def test_tls_deferred_valid_index(self):
        with tempfile.TemporaryDirectory() as d:
            self._indexed(d)
            rc,cmd=self._tls_probe(d)
            self.assertEqual(rc,0)
            self.assertEqual(cmd.call_args.args[0],["/usr/bin/openssl","x509","-subject_hash","-noout"])

    def test_tls_deferred_wrong_index(self):
        with tempfile.TemporaryDirectory() as d:
            self._indexed(d)
            self.assertEqual(self._tls_probe(d,digest=b"deadbeef")[0],5)

    def test_tls_deferred_invalid_cert(self):
        with tempfile.TemporaryDirectory() as d:
            self._indexed(d)
            rc,cmd=self._tls_probe(d,error=ssl.SSLError("invalid"))
            self.assertEqual(rc,5)
            cmd.assert_not_called()

    def test_tls_deferred_not_ca(self):
        with tempfile.TemporaryDirectory() as d:
            self._indexed(d)
            self.assertEqual(self._tls_probe(d,ca=0)[0],5)

    def test_tls_deferred_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=self._indexed(d,"actual.pem")
            (Path(d)/"abcdef12.0").symlink_to(p)
            self.assertEqual(self._tls_probe(d)[0],0)

    def test_tls_deferred_probe_unverified(self):
        e=inspect(D["TLS"],available,run_result(5))
        self.assertEqual(e.state,"UNVERIFIED")
        self.assertIn("non conclusiva",e.reason)

    def test_timeout_unverified(self):
        self.assertEqual(P["python_check"]("python",lambda args:None),"UNVERIFIED")

    def test_execute_no_network_or_shell(self):
        with patch("subprocess.run",return_value=response()) as mock:
            P["execute"](["/usr/bin/python3","-I","-B","-c","pass"])
            kw=mock.call_args.kwargs
            self.assertEqual(kw["env"],P["ENV"])
            self.assertEqual(kw["timeout"],5)
            self.assertEqual(kw["cwd"],"/")
            self.assertNotIn("shell",kw)

    def test_execute_timeout(self):
        with patch("subprocess.run",side_effect=subprocess.TimeoutExpired("probe",5)):
            self.assertIsNone(P["execute"](["/usr/bin/python3"]))

    def test_ubuntu_exclusion(self):
        rows=P["inventory"](U22,lambda cap: P["Evidence"](cap.key,cap.role,"AVAILABLE","PRESENT","OWNER_VERSION",candidates=cap.packages))
        keys={r.key:r for r in rows}
        self.assertEqual(keys["debsecan"].state,"NOT_APPLICABLE")
        self.assertNotIn("python3-apt",keys)
        self.assertEqual(keys["oval"].candidates,("libopenscap8",))

    def test_debian_dedupe(self):
        rows=P["inventory"](D12,lambda cap:P["Evidence"](cap.key,cap.role,"AVAILABLE","PRESENT","OWNER_VERSION"))
        self.assertEqual(len(rows),len({r.key for r in rows}))
        self.assertIn("python3-apt",{r.key for r in rows})

    def test_unknown_no_backend_probe(self):
        rows=P["inventory"](("debian","99","future"),lambda cap:P["Evidence"](cap.key,cap.role,"AVAILABLE","PRESENT","OWNER_VERSION"))
        self.assertEqual({r.key:r.state for r in rows}["oval"],"UNVERIFIED")

if __name__=="__main__":
    unittest.main(verbosity=2)
