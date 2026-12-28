#!/usr/bin/python3
"""Offline hardening report model and publication contracts."""
import copy
import json
from pathlib import Path
import runpy
import unittest

LIB = Path(__file__).resolve().parents[2] / "usr/local/lib/sysguard"
B = runpy.run_path(str(LIB / "sysguard-report-combined.py"))
H = runpy.run_path(str(LIB / "sysguard-report-publish-cli.py"))
M = B["M"]
R = B["R"]

MODE = "check-hardening"
START = ("2026-12-27T00:00:00Z", 1000000)
END = ("2026-12-27T00:00:01Z", 1001000000)


def event(module, status="OK"):
    outcome = [
        int(status == s)
        for s in ("OK", "WARNING", "ERROR", "SKIPPED")
    ]
    started = status in ("OK", "WARNING")
    metrics = ()

    if started and module == "rkhunter":
        metrics = ("warning_messages", int(status == "WARNING"))
    elif started and module == "lynis":
        metrics = ("hardening_index", 95)

    fields = (
        module, "nativa", int(started), "Evidenza sintetica",
        "0" if started else "", "", 0,
        *outcome, len(metrics), *metrics,
    )

    return b"\0".join(str(x).encode() for x in fields) + b"\0"


def make_report(rkhunter="OK", lynis="OK", *,
                preflight=False, local=None, online=b"", actual=None):
    if preflight:
        backend = "preflight"
        data = b""
        counts = (0, 0, 1, 0, 0)
    else:
        backend = ""
        statuses = (rkhunter, lynis)
        data = event("rkhunter", rkhunter) + event("lynis", lynis)
        counts = (
            statuses.count("OK"),
            statuses.count("WARNING"),
            statuses.count("ERROR") + int(statuses == ("SKIPPED", "SKIPPED")),
            statuses.count("SKIPPED"),
            0,
        )

    if local is not None:
        data = local

    return B["build"](
        data, online, START, "2.4.6",
        "/var/log/sysguard-v2.log", MODE, backend,
        dict(zip(M["COUNTERS"], counts if actual is None else actual)),
        ended=END, host="AuditLab",
        os_info={"ID": "debian", "VERSION_ID": "12"},
        arch="x86_64", run_id="hardening-test",
    )


def exported(report):
    rc = report["summary"]["exit_code"]
    finalized = H["finalize"](report, rc, rc, "OK", "OK")
    return json.loads(H["P"]["serialize"](finalized, "json"))


class HardeningReport(unittest.TestCase):

    def test_complete_scope(self):
        report = make_report()
        self.assertEqual(report["mode"], MODE)
        self.assertEqual(report["schema_version"], 3)
        self.assertEqual(report["summary"]["exit_code"], 0)
        self.assertEqual(report["summary"]["scanner_started"], 2)

        rows = {r["module"]: r for r in report["records"]}
        for name in ("rkhunter", "lynis"):
            self.assertEqual(rows[name]["status"], "OK")

        for name in ("aide", "debsecan", "oval", "cve_correlation"):
            self.assertEqual(rows[name]["status"], "NOT_REQUESTED")
            self.assertFalse(rows[name]["started"])

    def test_warning(self):
        report = make_report("WARNING", "OK")
        self.assertEqual(report["summary"]["status"], "WARNING")
        self.assertEqual(report["summary"]["exit_code"], 10)

    def test_partial(self):
        report = make_report("SKIPPED", "OK")
        self.assertEqual(report["summary"]["status"], "PARTIAL")
        self.assertEqual(report["summary"]["exit_code"], 10)
        self.assertEqual(report["summary"]["scanner_started"], 1)

    def test_no_coverage(self):
        report = make_report("SKIPPED", "SKIPPED")
        self.assertEqual(report["global_errors"], 1)
        self.assertEqual(report["summary"]["exit_code"], 1)
        self.assertEqual(report["summary"]["scanner_started"], 0)

    def test_backend_error(self):
        report = make_report("ERROR", "OK")
        self.assertEqual(report["summary"]["exit_code"], 1)
        self.assertEqual(report["summary"]["scanner_started"], 1)

    def test_preflight(self):
        report = make_report(preflight=True)
        self.assertTrue(report["preflight_failed"])
        self.assertEqual(report["summary"]["scanner_started"], 0)
        self.assertEqual(report["summary"]["exit_code"], 1)
        rows = {r["module"]: r for r in report["records"]}
        self.assertEqual(rows["rkhunter"]["status"], "NOT_RUN")
        self.assertEqual(rows["lynis"]["status"], "NOT_RUN")
        self.assertEqual(rows["aide"]["status"], "NOT_REQUESTED")

    def test_wrong_event(self):
        with self.assertRaises(M["ContractError"]):
            make_report(local=event("aide") + event("lynis"))

    def test_extra_event(self):
        with self.assertRaises(M["ContractError"]):
            make_report(
                local=event("rkhunter") + event("lynis") + event("aide")
            )

    def test_online_stream(self):
        with self.assertRaises(M["ContractError"]):
            make_report(online=b"unexpected")

    def test_counter_mismatch(self):
        with self.assertRaises(M["ContractError"]):
            make_report(actual=(3, 0, 0, 0, 0))

    def test_out_of_scope_result(self):
        report = copy.deepcopy(make_report())
        row = report["records"][0]
        self.assertEqual(row["module"], "aide")
        row.update(status="OK", started=True, assurance="normal")

        with self.assertRaisesRegex(
            R["ContractError"], "fuori perimetro hardening"
        ):
            R["verified"](report)

    def test_export_and_render(self):
        for report in (
            make_report(),
            make_report("SKIPPED", "OK"),
            make_report("SKIPPED", "SKIPPED"),
            make_report(preflight=True),
        ):
            with self.subTest(status=report["summary"]["status"]):
                result = exported(report)
                self.assertEqual(result["schema_version"], 3)
                self.assertEqual(result["mode"], MODE)
                self.assertEqual(
                    result["finalization"]["process_exit_if_saved"],
                    report["summary"]["exit_code"],
                )

                text = R["plain"](result)
                self.assertIn("Hardening e ricerca rootkit", text)
                self.assertNotIn("\x1b", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
