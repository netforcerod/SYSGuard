#!/usr/bin/python3
import pathlib
import runpy
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import patch

M=runpy.run_path(str(pathlib.Path(__file__).resolve().parents[1] / "usr/local/lib/sysguard/sysguard-package-metadata.py"))
DEBIAN=("debian","12","bookworm")
JAMMY=("ubuntu","22.04","jammy")
I=M["Installed"]
C=M["Candidate"]


def response(output="", error="", rc=0):
    return SimpleNamespace(stdout=output,stderr=error,returncode=rc)


def policy(name="aide", installed="(none)", candidate="1.2-3"):
    return f"{name}:\n  Installed: {installed}\n  Candidate: {candidate}\n  Version table:\n     1.2-3 500\n"


class MetadataTests(unittest.TestCase):
    def test_installed(self):
        self.assertEqual(M["installed"]("aide",response("ii \taide\t1.2-3\n")),I("INSTALLED","1.2-3"))

    def test_held_architecture(self):
        self.assertEqual(M["installed"]("aide",response("hi \taide:amd64\t1:1.2-3+deb12u1\n")),I("INSTALLED","1:1.2-3+deb12u1"))

    def test_absence_exact(self):
        self.assertEqual(M["installed"]("aide",response(error="dpkg-query: no packages found matching aide\n",rc=1)),I("NOT_INSTALLED"))

    def test_nonzero_uncertain(self):
        self.assertEqual(M["installed"]("aide",response(error="permission denied",rc=1)),I("UNVERIFIED"))

    def test_residual_config(self):
        self.assertEqual(M["installed"]("aide",response("rc \taide\t1.2-3\n")),I("RESIDUAL_CONFIG","1.2-3"))

    def test_partial(self):
        self.assertEqual(M["installed"]("aide",response("iU \taide\t1.2-3\n")),I("PARTIAL","1.2-3"))

    def test_reinst_required(self):
        self.assertEqual(M["installed"]("aide",response("iiR\taide\t1.2-3\n")),I("PARTIAL","1.2-3"))

    def test_ambiguous_arch(self):
        self.assertEqual(M["installed"]("aide",response("ii \taide:amd64\t1\nii \taide:i386\t1\n")),I("UNVERIFIED"))

    def test_dpkg_wrong_name(self):
        self.assertEqual(M["installed"]("aide",response("ii \tother\t1\n")),I("UNVERIFIED"))

    def test_dpkg_bad_version(self):
        self.assertEqual(M["installed"]("aide",response("ii \taide\t$(cmd)\n")),I("UNVERIFIED"))

    def test_dpkg_warning(self):
        self.assertEqual(M["installed"]("aide",response("ii \taide\t1\n","warning")),I("UNVERIFIED"))

    def test_dpkg_no_response(self):
        self.assertEqual(M["installed"]("aide",None),I("UNVERIFIED"))

    def test_candidate(self):
        self.assertEqual(M["candidates"](("aide",),response(policy()))["aide"],C("AVAILABLE","1.2-3",None))

    def test_no_candidate(self):
        self.assertEqual(M["candidates"](("aide",),response(policy(candidate="(none)")))["aide"],C("NO_CANDIDATE"))

    def test_not_listed(self):
        self.assertEqual(M["candidates"](("aide",),response())["aide"],C("NOT_LISTED"))

    def test_batch(self):
        rows=M["candidates"](("aide","lynis","rkhunter"),response(policy()+policy("lynis","3.1","3.2")))
        self.assertEqual(rows["lynis"],C("AVAILABLE","3.2","3.1"))
        self.assertEqual(rows["rkhunter"],C("NOT_LISTED"))

    def test_warning(self):
        self.assertEqual(M["candidates"](("aide",),response(policy(),"W: permission denied"))["aide"],C("UNVERIFIED"))

    def test_nonzero(self):
        self.assertEqual(M["candidates"](("aide",),response(policy(),rc=100))["aide"],C("UNVERIFIED"))

    def test_incomplete(self):
        self.assertEqual(M["candidates"](("aide",),response("aide:\n  Installed: (none)\n"))["aide"],C("UNVERIFIED"))

    def test_duplicate(self):
        self.assertEqual(M["candidates"](("aide",),response(policy()+policy()))["aide"],C("UNVERIFIED"))

    def test_wrong_package(self):
        self.assertEqual(M["candidates"](("aide",),response(policy("other")))["aide"],C("UNVERIFIED"))

    def test_invalid_candidate(self):
        self.assertEqual(M["candidates"](("aide",),response(policy(candidate="--evil")))["aide"],C("UNVERIFIED"))

    def test_inspect_installed(self):
        self.assertEqual(M["advice"](I("INSTALLED","1"),C("AVAILABLE","2","1")),"INSPECT_INSTALLED_PACKAGE")

    def test_candidate_review(self):
        self.assertEqual(M["advice"](I("NOT_INSTALLED"),C("AVAILABLE","1")),"REVIEW_LOCAL_CANDIDATE")

    def test_residual_candidate_review(self):
        self.assertEqual(M["advice"](I("RESIDUAL_CONFIG","1"),C("AVAILABLE","2")),"REVIEW_LOCAL_CANDIDATE")

    def test_no_confirmed_candidate(self):
        for state in ("NO_CANDIDATE","NOT_LISTED"):
            self.assertEqual(M["advice"](I("NOT_INSTALLED"),C(state)),"NO_CONFIRMED_LOCAL_CANDIDATE")

    def test_metadata_disagree(self):
        self.assertEqual(M["advice"](I("INSTALLED","1"),C("AVAILABLE","2","3")),"VERIFY_METADATA")
        self.assertEqual(M["advice"](I("NOT_INSTALLED"),C("AVAILABLE","2","1")),"VERIFY_METADATA")

    def test_partial_advice(self):
        self.assertEqual(M["advice"](I("PARTIAL","1"),C("AVAILABLE","2")),"REVIEW_PACKAGE_STATE")

    def test_unknown_dpkg(self):
        self.assertEqual(M["advice"](I("UNVERIFIED"),C("AVAILABLE","1")),"VERIFY_METADATA")

    def test_unknown_apt(self):
        self.assertEqual(M["advice"](I("NOT_INSTALLED"),C("UNVERIFIED")),"VERIFY_METADATA")

    def test_allowlist_and_dedup(self):
        self.assertEqual(M["validate_names"](JAMMY,["libopenscap8","libopenscap8"]),("libopenscap8",))
        for name in ("openscap-scanner","debsecan","--evil","aide;ls"):
            with self.subTest(name=name),self.assertRaises(ValueError):
                M["validate_names"](JAMMY,[name])

    def test_unsupported_no_invocation(self):
        with self.assertRaises(ValueError):
            M["collect"](("debian","99","future"),["aide"],run=lambda _:self.fail("called"))

    def test_no_packages_no_invocation(self):
        self.assertEqual(M["collect"](DEBIAN,[],run=lambda _:self.fail("called")),())

    def test_collect_commands(self):
        calls=[]
        def run(args):
            calls.append(args)
            return response(policy()+policy("lynis")) if args[0]=="/usr/bin/apt-cache" else response(
                error=f"dpkg-query: no packages found matching {args[-1]}",rc=1)
        rows=M["collect"](DEBIAN,["aide","lynis","aide"],run)
        self.assertEqual([r.package for r in rows],["aide","lynis"])
        self.assertEqual(calls[0],["/usr/bin/apt-cache","-o","Dir::Cache::pkgcache=","-o","Dir::Cache::srcpkgcache=","policy","aide","lynis"])
        self.assertEqual(len(calls),3)
        self.assertTrue(all(c[:2]==["/usr/bin/dpkg-query","-W"] and c[-2]=="--" for c in calls[1:]))
        self.assertEqual(rows[0].action,"REVIEW_LOCAL_CANDIDATE")

    def test_enrich_unsupported(self):
        plan=SimpleNamespace(platform_supported=False,platform=DEBIAN,package_checks=("aide",))
        self.assertEqual(M["enrich"](plan,run=lambda _:self.fail("called")),())

    def test_fixed_environment_timeout(self):
        with patch("subprocess.run",return_value=response()) as run:
            M["execute"](["/usr/bin/apt-cache","policy","aide"])
            self.assertEqual(run.call_args.kwargs["env"],M["ENV"])
            self.assertEqual(run.call_args.kwargs["timeout"],15)
            self.assertEqual(run.call_args.kwargs["cwd"],"/")
            self.assertNotIn("shell",run.call_args.kwargs)
        with patch("subprocess.run",side_effect=subprocess.TimeoutExpired("apt-cache",15)):
            self.assertIsNone(M["execute"](["/usr/bin/apt-cache","policy","aide"]))


if __name__=="__main__":
    unittest.main(verbosity=2)
