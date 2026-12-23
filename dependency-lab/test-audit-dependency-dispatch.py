#!/usr/bin/python3
"""Prove transport and real dispatch with synthetic dependencies/scanners only."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / "usr/local/lib/sysguard"
A = runpy.run_path(str(LIB / "sysguard-audit-plan.py"))
C = runpy.run_path(str(LIB / "sysguard-audit-dependencies.py"))
O = runpy.run_path(str(LIB / "sysguard-report-offline.py"))
V = runpy.run_path(str(LIB / "sysguard-report-online.py"))
SOURCE = (ROOT / "usr/local/bin/sysguard-v2").read_text().rstrip()
assert SOURCE.endswith('main "$@"')
SOURCE = SOURCE[:-len('main "$@"')]


def decision(module, status="ELIGIBLE", reason=""):
    return SimpleNamespace(module=module, status=status,
                           blockers=(reason,) if reason else (), advisories=())


def config(command, alternate=()):
    names = ("aide","rkhunter","lynis") if command in ("--offline","--check") else ()
    modules = tuple(A["ModulePlan"](m, "cli" if m in alternate else "default",
                     "path" if m in alternate else "legacy" if m=="aide" else "native",
                     "/fixture/config" if m in alternate else None,
                     "TEST", "required" if m in alternate else "optional") for m in names)
    return A["AuditPlan"](command, False, "absent", modules)


class Operational(unittest.TestCase):
    def operation(self, command, *, alt=(), blocks=(), decisions=(), platform=None, reader_fail=False):
        trace = []
        def read():
            trace.append("platform")
            if reader_fail:
                raise OSError("fixture")
            return platform or {"ID":"debian","VERSION_ID":"12","VERSION_CODENAME":"bookworm"}
        def collect(*args, **kw):
            trace.append(("collect", args, kw))
            return SimpleNamespace(global_blockers=blocks, decisions=decisions), ()
        def semantic(*args):
            trace.append("semantic")
        deps=dict(C, collect=collect)
        args=(config(command,alt),"/fixture/classifier","/fixture/validator")
        if blocks:
            with self.assertRaises(A["PlanError"]):
                A["operational"](*args,dependency=deps,read_release=read,semantic_check=semantic)
            self.assertNotIn("semantic",trace)
            return trace
        result=A["operational"](*args,dependency=deps,read_release=read,semantic_check=semantic)
        self.assertEqual(len(result[:-1].split(b"\0")),30)
        self.assertEqual(trace[-1],"semantic")
        return trace,result[:-1].split(b"\0")

    def test_dependency_before_semantic(self):
        trace, fields=self.operation("--offline",alt=("aide",),decisions=(decision("aide"),))
        self.assertEqual(trace[0][0],"collect")
        self.assertEqual(trace[0][2]["alternate_profiles"],("aide",))
        self.assertEqual(trace[0][2]["internal_paths"]["lynis-validator"],"/fixture/validator")
        self.assertEqual(fields[15],b"ELIGIBLE")

    def test_global_blocks_semantic(self):
        self.operation("--offline",blocks=("python:MISSING",))

    def test_alternate_blocks_semantic(self):
        self.operation("--offline",alt=("lynis",),blocks=("lynis:ALTERNATE_PROFILE_DEPENDENCIES",),
                       decisions=(decision("lynis","ERROR","lynis-validator:UNVERIFIED"),))

    def test_online_platform(self):
        trace, fields=self.operation("--vulnerabilities-all")
        self.assertEqual(trace[0],"platform")
        self.assertEqual(fields[14],b"debsecan")

    def test_platform_failure_not_global(self):
        _, fields=self.operation("--check",reader_fail=True,decisions=(decision("aide"),))
        self.assertEqual(fields[14],b"error")
        self.assertEqual(fields[15],b"ELIGIBLE")

    def test_ubuntu_backend(self):
        _,fields=self.operation("--check",platform={"ID":"ubuntu","VERSION_ID":"22.04","VERSION_CODENAME":"jammy"})
        self.assertEqual(fields[14],b"oval")


class Dispatch(unittest.TestCase):
    def execute(self, command, decisions, backend="none", malformed=False, helper_fail=False):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"fixture.sh"
            payload=A["operational_transport"](config(command),SimpleNamespace(decisions=decisions),backend)
            (root/"payload").write_bytes(payload if not malformed else payload[:-20])
            for name in ("aide","rkhunter","lynis","debsecan","oscap"):
                (root/name).symlink_to("/usr/bin/true")
            # No production logs, lock, native binaries or network.
            mock=r"""
LOCK_DIR="$PWD"
LOG_FILE="$PWD/test.log"
: > "$LOG_FILE"
AIDE="$PWD/aide" RKHUNTER="$PWD/rkhunter" LYNIS="$PWD/lynis"
DEBSECAN="$PWD/debsecan" OSCAP="$PWD/oscap"
log() { printf '%s\n' "$*"; }
log_only() { :; }
section_heading() { :; }
python_helper() {
    local helper="$1"; shift
    [[ "$helper" == sysguard-audit-plan.py && "$1" == --operational-transport ]] || return 99
    [[ "$FAIL" == 0 ]] || { echo '[ERROR] fixture failure' >&2; return 1; }
    cat "$PWD/payload"
}
resolve_vulnerability_backend() { echo WRONG_BACKEND; return 1; }
fake_audit() { echo "SCAN:$1"; REPORT_STARTED=1; result_ok "fixture"; }
aide_audit() { fake_audit aide; }
rkhunter_check() { fake_audit rkhunter; }
lynis_check() { fake_audit lynis; }
debsecan_check() { fake_audit debsecan; }
oval_check() { REPORT_HELPER=0; fake_audit oval; }
if ! load_audit_plan "$1"; then exit 1; fi
if [[ "$1" == --offline || "$1" == --check ]]; then
    REPORT_RECORDS="$PWD/offline"
    report_offline_module aide legacy optional AIDE AIDE aide_audit
    report_offline_module rkhunter native optional rkhunter RKHUNTER rkhunter_check
    report_offline_module lynis native optional Lynis LYNIS lynis_check
fi
if [[ "$1" != --offline ]]; then
    REPORT_RECORDS="$PWD/online"
    REPORT_ONLINE=1
    if [[ "$1" == --vulnerabilities-all ]]; then vulnerability_dispatch required all
    elif [[ "$1" == --check ]]; then vulnerability_dispatch optional auto
    else vulnerability_dispatch required auto; fi
fi
check_audit_coverage
printf 'COUNTS:%s:%s:%s\n' "$CONTROLS_OK" "$ERRORS" "$SKIPPED"
if (( ERRORS )); then exit 1; elif (( SKIPPED )); then exit 10; fi
"""
            script.write_text(SOURCE+"\n"+mock)
            proc=subprocess.run(["/bin/bash","--noprofile","--norc",str(script),command],
                                cwd=d,env=dict(os.environ,FAIL=str(int(helper_fail))),
                                text=True,capture_output=True,timeout=10)
            off=O["decode"]((root/"offline").read_bytes()) if (root/"offline").exists() else []
            online=V["decode"]((root/"online").read_bytes()) if (root/"online").exists() else {}
            return proc, {r["module"]:r for r in off}, online

    def test_optional_missing_no_scan(self):
        proc,off,_=self.execute("--offline",[decision("aide","SKIPPED","aide:MISSING"),decision("rkhunter"),decision("lynis")])
        self.assertEqual(proc.returncode,10,proc.stderr)
        self.assertNotIn("SCAN:aide",proc.stdout)
        self.assertEqual((off["aide"]["status"],off["aide"]["started"]),("SKIPPED",False))
        self.assertTrue(off["lynis"]["started"])

    def test_auxiliary_failure_no_scan(self):
        proc,off,_=self.execute("--offline",[decision("aide"),decision("rkhunter"),decision("lynis","ERROR","lynis-validator:UNVERIFIED")])
        self.assertEqual(proc.returncode,1,proc.stderr)
        self.assertNotIn("SCAN:lynis",proc.stdout)
        self.assertEqual((off["lynis"]["status"],off["lynis"]["started"]),("ERROR",False))
        self.assertTrue(off["aide"]["started"])

    def test_all_partial_correlation(self):
        proc,_,on=self.execute("--vulnerabilities-all",[decision("debsecan","ERROR","python3-apt:MISSING"),decision("oval")],"debsecan")
        self.assertEqual(proc.returncode,1,proc.stderr)
        self.assertEqual((on["debsecan"]["status"],on["debsecan"]["started"]),("ERROR",False))
        self.assertTrue(on["oval"]["started"])
        self.assertEqual(on["cve_correlation"]["status"],"NOT_RUN")

    def test_fallback_frozen(self):
        proc,_,on=self.execute("--vulnerabilities",[decision("oval")],"debsecan")
        self.assertEqual(proc.returncode,0,proc.stderr)
        self.assertNotIn("SCAN:debsecan",proc.stdout)
        self.assertTrue(on["oval"]["started"])

    def test_no_fallback_on_auxiliary(self):
        proc,_,on=self.execute("--vulnerabilities",[decision("debsecan","ERROR","python3-apt:MISSING")],"debsecan")
        self.assertEqual(proc.returncode,1,proc.stderr)
        self.assertNotIn("SCAN:",proc.stdout)
        self.assertNotIn("oval",on)

    def test_malformed_transport(self):
        proc,_,_=self.execute("--offline",[decision("aide")],malformed=True)
        self.assertEqual(proc.returncode,1,proc.stderr)
        self.assertNotIn("SCAN:",proc.stdout)

    def test_helper_failure(self):
        proc,_,_=self.execute("--offline",[],helper_fail=True)
        self.assertEqual(proc.returncode,1)
        self.assertIn("fixture failure",proc.stdout)
        self.assertNotIn("SCAN:",proc.stdout)

    def test_all_skipped_no_false_success(self):
        proc,off,_=self.execute("--offline",[decision(m,"SKIPPED",m+":MISSING") for m in ("aide","rkhunter","lynis")])
        self.assertEqual(proc.returncode,1)
        self.assertIn("Nessun controllo operativo",proc.stdout)
        self.assertTrue(all(not off[m]["started"] for m in ("aide","rkhunter","lynis")))


if __name__=="__main__":
    unittest.main(verbosity=2)
