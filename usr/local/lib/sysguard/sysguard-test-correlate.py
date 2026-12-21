#!/usr/bin/python3
import contextlib
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest

m=runpy.run_path(str(Path(__file__).with_name("sysguard-correlate.py")))
A="CVE-2026-1234"
B="CVE-2026-2345"
C="CVE-2026-3456"


def db_report(total=2,cves=2,packages=1,report=2,review=0,ignore=0):
    return [f"Segnalazioni complessive: {total}",f"CVE univoche: {cves}",
            f"Pacchetti coinvolti: {packages}",f"  REPORT: {report}",
            f"  REVIEW: {review}",f"  IGNORE: {ignore}"]


def raw(*cves):
    return [f"{cve} pkg (fixed)" for cve in cves]


def db(rows=None,report=None,rc=10):
    return m["debsecan"](raw(A,B) if rows is None else rows,
                         db_report() if report is None else report,rc)


def record(ident=1,cls="vulnerability",state="true",refs=None):
    return json.dumps(dict(definition_id=f"oval:org.debian:def:{ident}",
                           **{"class":cls},state=state,references=[A] if refs is None else refs))


def log(patch=0,vuln=1,unknown=0):
    result=["Definizioni feed: 20"]
    for cls,num in (("patch",patch),("vulnerability",vuln)):
        u=unknown if cls=="vulnerability" else 0
        result += [f"Definizioni {cls}: 10",f"  true: {num}",
                    f"  false: {10-num-u}","  not applicable: 0","  error: 0",
                    f"  unknown: {u}","  not evaluated: 0",f"  Dettagli strutturati registrati: {num+u}"]
    return result


def ov(rows=None,summary=None,rc=10):
    return m["oval_details"]([record()] if rows is None else rows,
                             log() if summary is None else summary,rc)


class Tests(unittest.TestCase):
    def test_intersection(self):
        self.assertEqual(m["compare"](db()[0],ov([record(refs=[A,C])])[0]),({A},{B},{C}))
    def test_db_duplicate_raw(self):
        data,counts=db(raw(A,A),db_report(cves=1))
        self.assertEqual(data[A]["pkg"],2)
    def test_db_multiarch(self):
        data,_=db([f"{A} pkg:amd64 (fixed)",f"{A} pkg:i386 (fixed, obsolete)"],db_report(cves=1,packages=2))
        self.assertEqual(set(data[A]),{"pkg:amd64","pkg:i386"})
    def test_db_empty(self):
        self.assertFalse(db([],db_report(0,0,0,0),0)[0])
    def test_db_bad_line(self):
        with self.assertRaises(ValueError): db(["download failed"])
    def test_db_count_mismatch(self):
        with self.assertRaises(ValueError): db(raw(A))
    def test_db_unique_mismatch(self):
        with self.assertRaises(ValueError): db(raw(A,A))
    def test_db_pkg_mismatch(self):
        with self.assertRaises(ValueError): db(report=db_report(packages=9))
    def test_db_action_sum(self):
        with self.assertRaises(ValueError): db(report=db_report(report=1))
    def test_db_ignore(self):
        with self.assertRaises(ValueError): db(report=db_report(report=1,ignore=1))
    def test_db_status_error(self):
        with self.assertRaises(ValueError): db(rc=2)
    def test_db_status_incoherent(self):
        with self.assertRaises(ValueError): db(rc=0)
    def test_db_duplicate_counter(self):
        with self.assertRaises(ValueError): db(report=db_report()+["  IGNORE: 0"])
    def test_db_invalid_extra_counter(self):
        with self.assertRaises(ValueError): db(report=db_report()+["  IGNORE: invalid"])
    def test_db_error_report(self):
        with self.assertRaises(ValueError): db(report=db_report()+["[ERROR] errore"])
    def test_db_missing_counter(self):
        with self.assertRaises(ValueError): db(report=db_report()[:-1])
    def test_oval_empty(self):
        self.assertFalse(ov([],log(vuln=0),0)[0])
    def test_oval_multiple_def_same_cve(self):
        data,_,counts=ov([record(1),record(2)],log(vuln=2))
        self.assertEqual(len(data[A]),2)
        self.assertEqual(counts["vulnerability"],2)
    def test_oval_no_cve(self):
        data,no_ref,_=ov([record(refs=["DSA-1234-1"])])
        self.assertFalse(data)
        self.assertEqual(len(no_ref),1)
    def test_oval_duplicate_id(self):
        with self.assertRaises(ValueError): ov([record(),record()],log(vuln=2))
    def test_oval_unknown(self):
        with self.assertRaises(ValueError): ov([record(state="unknown")])
    def test_oval_partial(self):
        with self.assertRaises(ValueError): ov([],log(vuln=0,unknown=1),0)
    def test_oval_missing_record(self):
        with self.assertRaises(ValueError): ov([])
    def test_oval_extra_record(self):
        with self.assertRaises(ValueError): ov([record(),record(2)])
    def test_oval_wrong_class(self):
        with self.assertRaises(ValueError): ov([record(cls="patch")])
    def test_oval_code_error(self):
        with self.assertRaises(ValueError): ov(rc=2)
    def test_oval_code_inconsistent(self):
        with self.assertRaises(ValueError): ov(rc=0)
    def test_compat_no_findings(self):
        self.assertFalse(ov([],["Attendibilita temporale feed: DEBIAN_COMPAT"]+log(vuln=0),11)[0])
    def test_compat_findings(self):
        self.assertIn(A,ov(summary=["Attendibilita temporale feed: DEBIAN_COMPAT"]+log(),rc=12)[0])
    def test_compat_missing_marker(self):
        with self.assertRaises(ValueError): ov(rc=12)
    def test_compat_marker_strict_rc(self):
        with self.assertRaises(ValueError): ov(summary=["Attendibilita temporale feed: DEBIAN_COMPAT"]+log())
    def test_compat_no_findings_wrong_rc(self):
        with self.assertRaises(ValueError): ov(summary=["Attendibilita temporale feed: DEBIAN_COMPAT"]+log(),rc=11)
    def test_compat_duplicate_marker(self):
        with self.assertRaises(ValueError): ov(summary=["Attendibilita temporale feed: DEBIAN_COMPAT"]*2+log(),rc=12)
    def test_compat_bad_marker(self):
        with self.assertRaises(ValueError): ov(summary=["Attendibilita temporale feed: fake"]+log(),rc=12)
    def test_strict_marker(self):
        self.assertIn(A,ov(summary=["Attendibilita temporale feed: STRICT"]+log())[0])
    def test_oval_duplicate_counter(self):
        with self.assertRaises(ValueError): ov(summary=log()+["  true: 1"])
    def test_oval_invalid_extra_counter(self):
        with self.assertRaises(ValueError): ov(summary=log()+["  true: invalid"])
    def test_oval_error_log(self):
        with self.assertRaises(ValueError): ov(summary=log()+["[ERROR] errore"])
    def test_oval_feed_mismatch(self):
        with self.assertRaises(ValueError): ov(summary=["Definizioni feed: 21"]+log()[1:])
    def test_oval_bad_json(self):
        with self.assertRaises(ValueError): ov(["oops"])
    def test_oval_duplicate_key(self):
        with self.assertRaises(ValueError): ov(['{"class":"patch",'+record()[1:]])
    def test_oval_bad_reference(self):
        with self.assertRaises(ValueError): ov([record(refs=["bad"])])
    def test_oval_duplicate_reference(self):
        with self.assertRaises(ValueError): ov([record(refs=[A,A])])
    def test_oval_bad_id(self):
        with self.assertRaises(ValueError): ov([record().replace("org.debian","com.ubuntu")])
    def test_oval_blank(self):
        with self.assertRaises(ValueError): ov([""])
    def test_summary_status(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m["display"](*db(),*ov()),10)
            self.assertEqual(m["display"](*db([],db_report(0,0,0,0),0),*ov([],log(vuln=0),0)),0)
            self.assertEqual(m["display"](*db([],db_report(0,0,0,0),0),*ov([record(refs=[])])),10)
    def test_do_not_suppress(self):
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):
            m["display"](*db(),*ov([record(refs=[A,C])]),show_all=True)
        text=buf.getvalue()
        self.assertIn("CVE_COMUNE | "+A,text)
        self.assertIn("DEBSECAN_ONLY | "+B,text)
        self.assertIn("OVAL_ONLY | "+C,text)
    def test_nonregular(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError): list(m["lines"](Path(d)))
    def test_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"real"; p.write_text("x")
            q=Path(d)/"link";q.symlink_to(p)
            with self.assertRaises(OSError): list(m["lines"](q))
    def test_fifo(self):
        import os
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"fifo";os.mkfifo(p)
            with self.assertRaises(ValueError): list(m["lines"](p))
    def test_missing(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(OSError): list(m["lines"](Path(d)/"missing"))
    def test_audit_lab_synthetic(self):
        cves=[f"CVE-2026-{i+1000}" for i in range(6261)]
        rows=[f"{cve} pkg (fixed)" for cve in cves]
        rows+=rows[:1]*32673
        d,counts=db(rows,db_report(38934,6261,1,38934))
        refs=cves[:14]+[C]
        records=[record(i+1,refs=[cve]) for i,cve in enumerate(refs)]
        # C may coincide with synthetic CVE range: use deliberately distinct year.
        records[-1]=record(15,refs=["CVE-2025-9999"])
        # Construct explicit summary instead of relying on line offsets.
        summary=["Definizioni feed: 30","Definizioni patch: 10","  true: 0","  false: 10",
                 "  not applicable: 0","  error: 0","  unknown: 0","  not evaluated: 0",
                 "  Dettagli strutturati registrati: 0","Definizioni vulnerability: 20","  true: 15",
                 "  false: 5","  not applicable: 0","  error: 0","  unknown: 0","  not evaluated: 0",
                 "  Dettagli strutturati registrati: 15"]
        o,_,_=ov(records,summary)
        self.assertEqual(tuple(map(len,m["compare"](d,o))),(14,6247,1))


if __name__=="__main__":
    result=unittest.TextTestRunner(verbosity=2,stream=__import__("sys").stdout).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    bad=len(result.errors)+len(result.failures)
    print("="*60)
    print(f"TEST SUPERATI: {result.testsRun-bad}\nTEST FALLITI:  {bad}\nTEST TOTALI:   {result.testsRun}")
    print("="*60)
    raise SystemExit(not result.wasSuccessful())
