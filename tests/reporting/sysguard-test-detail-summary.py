#!/usr/bin/python3
"""B2a display-only summary fixtures; no scanner execution or real logs."""
from io import BytesIO
from pathlib import Path
import runpy
import subprocess
import unittest

LIB = Path(__file__).resolve().parents[2] / "usr/local/lib/sysguard"
P = runpy.run_path(str(LIB / "sysguard-detail-summary.py"))
M = runpy.run_path(str(LIB / "sysguard-report-online.py"))

DB = """RISULTATI ANALISI DEBSECAN
Segnalazioni complessive:    10
CVE univoche:                 5
Pacchetti coinvolti:          3
  Debian standard/security:  7
  Repository di terze parti: 3
  REPORT: 7
  REVIEW: 3
  IGNORE: 0
  Gruppi: 3
  Coppie CVE/gruppo: 8
  Ripetizioni aggregabili: 2
  package | 1 | THIRD_PARTY | repo
    Pacchetti: package [amd64]
    Segnalazioni: 8 | CVE univoche: 5
  Aggregazione informativa: nessuna segnalazione esclusa.
"""
OV = """Feed OVAL: https://example.invalid/feed
Timestamp feed UTC: 2026-12-22T11:00:00+00:00
Attendibilita temporale feed: STRICT
Definizioni feed: 20
Definizioni patch: 5
  true: 1
  false: 4
Definizioni vulnerability: 15
  true: 2
  false: 13
  Dettagli strutturati registrati: 2
  [VULNERABILITY TRUE] oval:org.debian:def:1 CVE-2026-1234
"""
COR = """CORRELAZIONE INFORMATIVA CVE DEBSECAN / OVAL
Segnalazioni grezze debsecan --only-fixed: 10
CVE univoche debsecan: 10
Definizioni positive OVAL: 2
CVE univoche OVAL: 2
CVE comuni: 1
CVE solo debsecan: 9
CVE solo OVAL: 1
CVE univoche complessive: 11
Definizioni OVAL positive senza riferimento CVE: 0
CVE_COMUNE | CVE-2026-1234
  debsecan: package
  OVAL: oval:org.debian:def:1 (vulnerability)
Confronto per CVE, non per pacchetto/versione; nessuna esclusione.
"""


def compact(kind, text):
    return list(P["compact"](kind, BytesIO(text.encode() if isinstance(text,str) else text)))


class SummaryTests(unittest.TestCase):
    def test_db_metrics_parity(self):
        self.assertEqual(M["metrics"]("debsecan",DB.splitlines()),
                         M["metrics"]("debsecan",compact("debsecan-analysis",DB)))

    def test_oval_metrics_parity(self):
        self.assertEqual(M["metrics"]("oval",OV.splitlines()),
                         M["metrics"]("oval",compact("oval",OV)))

    def test_correlation_metrics_parity(self):
        self.assertEqual(M["metrics"]("cve_correlation",COR.splitlines()),
                         M["metrics"]("cve_correlation",compact("correlation",COR)))

    def test_db_group_details_excluded(self):
        out="\n".join(compact("debsecan-analysis",DB))
        self.assertNotIn("package",out)
        self.assertIn("  Gruppi: 3",out)
        self.assertIn("  Repository di terze parti: 3",out)

    def test_oval_ids_excluded(self):
        out="\n".join(compact("oval",OV))
        self.assertNotIn("oval:org",out)
        self.assertNotIn("CVE-2026-",out)
        self.assertIn("Attendibilita temporale feed: STRICT",out)

    def test_correlation_details_excluded(self):
        out="\n".join(compact("correlation",COR))
        self.assertNotIn("CVE_COMUNE |",out)
        self.assertNotIn("package",out)
        self.assertIn("Confronto per CVE, non per pacchetto/versione; nessuna esclusione.",out)

    def test_debsecan_large_raw(self):
        out=compact("debsecan-raw","CVE-2026-1234 package\n"*12000)
        self.assertEqual(out,["Righe non riportate nel riepilogo: 12000"])

    def test_dns_diagnostic(self):
        out=compact("debsecan-raw","error: [Errno -2] Name or service not known\n")
        self.assertEqual(out,["error: [Errno -2] Name or service not known"])

    def test_oval_compat(self):
        value="Attendibilita temporale feed: DEBIAN_COMPAT\n[WARNING] Eccezione temporale Debian esplicita; data XML non confermata.\n"
        self.assertEqual(compact("oval",value),value.splitlines())

    def test_oval_future_error(self):
        value="[ERROR] OVAL: Timestamp feed nel futuro oltre la tolleranza."
        self.assertEqual(compact("oval",value),[value])

    def test_error_with_cve_not_repeated(self):
        out=compact("oval","[ERROR] CVE-2026-1234\n")
        self.assertEqual(out,["Righe non riportate nel riepilogo: 1"])

    def test_control_sequences(self):
        for bad in (b"[ERROR] \x1b[31mred\n",b"[ERROR] bad\rmore\n",
                    b"[ERROR] bad\x00\n",b"[ERROR] \xff\n"):
            self.assertEqual(compact("oval",bad),["Righe non riportate nel riepilogo: 1"])

    def test_long_line_no_partial_match(self):
        raw=b"[ERROR] "+b"x"*100000+b"\nDefinizioni feed: 20\n"
        self.assertEqual(compact("oval",raw),
                         ["Definizioni feed: 20","Righe non riportate nel riepilogo: 1"])

    def test_long_last_line(self):
        self.assertEqual(compact("oval",b"x"*10000),
                         ["Righe non riportate nel riepilogo: 1"])

    def test_bounded_diagnostics(self):
        out=compact("oval","[ERROR] diagnostic\n"*1000+"Definizioni feed: 20\n")
        self.assertEqual(out.count("[ERROR] diagnostic"),P["MAX_DIAGNOSTICS"])
        self.assertIn("Definizioni feed: 20",out)

    def test_summary_bound(self):
        out=compact("oval","Definizioni feed: 20\n"*10000)
        self.assertEqual(len(out),P["MAX_SUMMARY"]+1)

    def test_empty(self):
        self.assertEqual(compact("debsecan-raw",b"\n\n"),[])

    def test_final_line_without_newline(self):
        self.assertEqual(compact("oval","Definizioni feed: 20"),["Definizioni feed: 20"])

    def test_fake_counter_not_canonical(self):
        out=compact("debsecan-analysis","  CVE univoche: 700\nCVE univoche: 7 trailing\n")
        self.assertEqual(out,["Righe non riportate nel riepilogo: 2"])

    def test_wrong_kind(self):
        with self.assertRaises(ValueError): compact("unknown",DB)

    def test_cli_pipeline(self):
        r=subprocess.run(["/usr/bin/python3","-I",str(LIB/"sysguard-detail-summary.py"),"oval"],
                         input=OV.encode(),capture_output=True)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(r.stdout.decode().splitlines(),compact("oval",OV))


if __name__ == "__main__":
    unittest.main(verbosity=2)
