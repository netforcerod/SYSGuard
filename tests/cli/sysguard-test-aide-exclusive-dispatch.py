import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from jsonschema import Draft202012Validator, FormatChecker

ROOT=Path(__file__).resolve().parents[2]
CLI=ROOT/"usr/local/bin/sysguard-v2"
LIB=ROOT/"usr/local/lib/sysguard"
V=Draft202012Validator(json.loads((ROOT/"REPORT-SCHEMA-v5.json").read_text()),format_checker=FormatChecker())

STUBS=r'''
# Never use operational paths. Every simulated scanner call is intercepted.
AIDE="/usr/bin/false"
AIDE_CONF="$SG_WORK/aide.conf"
AIDE_DB="$SG_WORK/aide.db"
LOCK_DIR="$SG_WORK"
LOCK_FILE="$SG_WORK/unused.lock"
LOG_FILE="$SG_WORK/audit.log"
trace() { printf '%s\n' "$*" >> "$SG_WORK/trace"; }
require_root() { trace root; }
acquire_lock() {
    trace lock
    [[ "$SG_CASE" != lock-fail ]] || return 1
    LOCK_FD=99
}
release_lock() {
    trace release
    local f
    for f in "${TMP_FILES[@]}"; do [[ ! -e "$f" ]] || exit 91; done
    LOCK_FD=""
}
init_log() { trace log; : > "$LOG_FILE"; }
new_temp() {
    REPLY=""
    if [[ "$SG_CASE" == temp-fail && ! -e "$SG_WORK/temp-marker" ]]; then
        : > "$SG_WORK/temp-marker"
        return 1
    fi
    REPLY="$(mktemp -- "$SG_WORK/temp.XXXXXXXX")" || return 1
    TMP_FILES+=("$REPLY")
}
python_helper() {
    local helper="$1"
    shift
    case "$helper:$1" in
        sysguard-audit-plan.py:--validate)
            /usr/bin/python3 -B -I "$SG_LIB/$helper" "$@"
            ;;
        sysguard-audit-plan.py:--operational-transport)
            trace plan
            [[ "$SG_CASE" != plan-fail ]] || return 1
            [[ "$4" == --check-aide ]] || exit 91
            local origin=default mode=legacy path="" state=ELIGIBLE reason=""
            if [[ "$SG_PROFILE" == 1 ]]; then
                origin=cli; mode=path; path="$SG_WORK/aide.conf"
            fi
            if [[ "$SG_CASE" == dependency-error ]]; then state=ERROR; reason="Synthetic AIDE unavailable"; fi
            printf '%s\0' --check-aide 0 "$origin" "$mode" "$path" required \
                none none "" optional none none "" optional none \
                "$state" "$reason" "" NOT_REQUESTED "" "" NOT_REQUESTED "" "" NOT_REQUESTED "" "" NOT_REQUESTED "" ""
            ;;
        sysguard-report-offline.py:clock|sysguard-report-combined.py:render|sysguard-report-publish-cli.py:read-snapshot)
            if [[ "$helper" == sysguard-report-combined.py && "$SG_CASE" == render-fail ]]; then return 2; fi
            /usr/bin/python3 -B -I "$SG_LIB/$helper" "$@"
            ;;
        sysguard-report-publish-cli.py:validate|sysguard-report-publish-cli.py:validate-operator)
            trace validate
            return 0
            ;;
        sysguard-report-publish-cli.py:preflight|sysguard-report-publish-cli.py:preflight-operator)
            trace destination
            [[ "$SG_CASE" != destination-fail ]] || return 1
            if [[ "$1" == preflight-operator ]]; then printf '%s\n' "$SG_WORK/operator.json"; fi
            ;;
        sysguard-report-publish-cli.py:publish|sysguard-report-publish-cli.py:publish-operator)
            trace "$1"
            # Finalization only: no publisher or operator privilege switch.
            /usr/bin/python3 -B -I -c '
import json, os, runpy, sys
from pathlib import Path
work=Path(os.environ["SG_WORK"])
assert (work/"trace").read_text().splitlines()[-2]=="release"
p=runpy.run_path(os.environ["SG_LIB"]+"/sysguard-report-publish-cli.py")
s=p["parse"](sys.stdin.buffer.read())
f=p["finalize"](s,int(sys.argv[1]),int(sys.argv[2]),sys.argv[3],sys.argv[4])
(work/"final.json").write_text(json.dumps(f))
' "$4" "$5" "$6" "$7" || return 1
            [[ "$SG_CASE" != publication-fail ]]
            ;;
        *) trace "FORBIDDEN helper $helper $*"; exit 91 ;;
    esac
}
run_logged() {
    if [[ "$1" == --progress ]]; then shift 2; fi
    local output="$1"
    shift
    : > "$output"
    if [[ "$1" == "$AIDE" && "$#" == 3 && "$2" == "--config=$AIDE_CONF" ]]; then
        case "$3" in
            --config-check) trace config-check; [[ "$SG_CASE" != config-error ]] ;;
            --check) trace native-check; return "$SG_NATIVE_RC" ;;
            *) exit 91 ;;
        esac
    elif [[ "$#" == 5 && "$1" == python_helper && "$2" == sysguard-aide-dispatch.py &&
             "$3" == check && "$4" == "$SG_WORK/aide.conf" && "$5" == 99 ]]; then
        trace profile-check
        return "$SG_NATIVE_RC"
    else
        trace "FORBIDDEN run $*"
        exit 91
    fi
}
# These barriers prevent any path outside the dedicated audit.
rkhunter_check() { trace FORBIDDEN; exit 91; }
lynis_check() { trace FORBIDDEN; exit 91; }
debsecan_check() { trace FORBIDDEN; exit 91; }
oval_check() { trace FORBIDDEN; exit 91; }
vulnerability_dispatch() { trace FORBIDDEN; exit 91; }
aide_init() { trace FORBIDDEN; exit 91; }
aide_update() { trace FORBIDDEN; exit 91; }
aide_compare() { trace FORBIDDEN; exit 91; }
aide_promote() { trace FORBIDDEN; exit 91; }
rkhunter_propupd() { trace FORBIDDEN; exit 91; }
'''

class AideDispatchTests(unittest.TestCase):
    def invoke(self, *, args=(), case="", code=0, profile=False, report=True, db=True):
        with tempfile.TemporaryDirectory() as d:
            w=Path(d)
            script=CLI.read_text()
            anchor='\nmain "$@"\n'
            self.assertEqual(script.count(anchor),1)
            h=w/"harness"
            h.write_text(script.replace(anchor,"\n"+STUBS+anchor))
            self.assertTrue(Path("/usr/bin/false").is_file() and os.access("/usr/bin/false",os.X_OK))
            (w/"aide.conf").touch()
            if db: (w/"aide.db").touch()
            env=dict(PATH="/usr/bin:/bin",LC_ALL="C",TERM="dumb",HOME=d,SG_WORK=d,
                     SG_LIB=str(LIB),SG_CASE=case,SG_NATIVE_RC=str(code),SG_PROFILE=str(int(profile)))
            cmd=["/bin/bash","--noprofile","--norc",str(h),"--check-aide","--color=never"]
            if report: cmd+=["--report="+str(w/"report.json"),"--report-format=json"]
            if profile: cmd+=["--conf-aide="+str(w/"aide.conf")]
            p=subprocess.run(cmd+list(args),env=env,cwd=d,capture_output=True,text=True,timeout=20)
            t=(w/"trace").read_text().splitlines() if (w/"trace").exists() else []
            s=json.loads((w/"final.json").read_text()) if (w/"final.json").exists() else None
            self.assertNotEqual(p.returncode,91,(p,t))
            self.assertFalse(any("FORBIDDEN" in x for x in t),t)
            if s: V.validate(s)
            return p,t,s

    def audit(self,expected,*,scans,started,status,**kw):
        p,t,s=self.invoke(**kw)
        self.assertEqual(p.returncode,expected,(p,t,s))
        self.assertIsNotNone(s,(p,t))
        self.assertEqual(s["summary"]["exit_code"],expected)
        self.assertEqual(s["summary"]["scanner_started"],started)
        self.assertEqual(s["records"][0]["status"],status)
        self.assertEqual(s["mode"],"aide")
        self.assertEqual([x for x in t if x in ("config-check","native-check","profile-check")],scans)
        self.assertEqual(t[-2:],["release","publish"])
        self.assertEqual([r["status"] for r in s["records"][1:]],["NOT_REQUESTED"]*5)
        return s

    def test_legacy_clean(self):
        s=self.audit(0,scans=["config-check","native-check"],started=1,status="OK")
        self.assertEqual(s["summary"]["counters"]["controls_ok"],2)
        self.assertEqual(s["records"][0]["native_exit"],0)
    def test_legacy_differences(self):
        for rc in range(1,8):
            with self.subTest(rc=rc):
                s=self.audit(10,code=rc,scans=["config-check","native-check"],started=1,status="WARNING")
                self.assertEqual(s["records"][0]["native_exit"],rc)
    def test_legacy_native_error(self):
        self.audit(1,code=14,scans=["config-check","native-check"],started=1,status="ERROR")
    def test_config_error(self):
        self.audit(1,case="config-error",scans=["config-check"],started=0,status="ERROR")
    def test_missing_database(self):
        self.audit(1,db=False,scans=["config-check"],started=0,status="ERROR")
    def test_profile_clean(self):
        s=self.audit(0,profile=True,scans=["profile-check"],started=1,status="OK")
        self.assertEqual(s["records"][0]["helper_exit"],0)
        self.assertNotIn("native_exit",s["records"][0])
    def test_profile_warning(self):
        self.audit(10,profile=True,code=10,scans=["profile-check"],started=1,status="WARNING")
    def test_profile_error(self):
        self.audit(1,profile=True,code=1,scans=["profile-check"],started=1,status="ERROR")
    def test_profile_unexpected_cancellation(self):
        self.audit(1,profile=True,code=20,scans=["profile-check"],started=1,status="ERROR")
    def test_dependency_error(self):
        self.audit(1,case="dependency-error",scans=[],started=0,status="ERROR")
    def test_preflight_block(self):
        s=self.audit(1,case="plan-fail",scans=[],started=0,status="NOT_RUN")
        self.assertTrue(s["preflight_failed"])
    def test_without_publication(self):
        p,t,s=self.invoke(report=False)
        self.assertEqual(p.returncode,0,(p,t))
        self.assertIn("Integrita filesystem (AIDE)",p.stdout)
        self.assertEqual(t[-1],"release")
        self.assertIsNone(s)
    def test_destination_rejected(self):
        p,t,s=self.invoke(case="destination-fail")
        self.assertEqual(p.returncode,1)
        self.assertEqual(t,["validate","root","destination"])
        self.assertIsNone(s)
    def test_lock_rejected(self):
        p,t,s=self.invoke(case="lock-fail")
        self.assertEqual(p.returncode,1)
        self.assertEqual(t[-1],"lock")
        self.assertIsNone(s)
    def test_invalid_args(self):
        for arg in ("--conf-rkhunter=default","--conf-lynis=default","--allow-debian-feed-time-anomaly","--aide-promote"):
            with self.subTest(arg=arg):
                p,t,s=self.invoke(args=(arg,),report=False)
                self.assertEqual(p.returncode,2,(p,t))
                self.assertNotIn("root",t)
                self.assertIsNone(s)
    def test_operator(self):
        p,t,s=self.invoke(args=("--report-as=operator",))
        self.assertEqual(p.returncode,0,(p,t,s))
        self.assertIsNotNone(s)
        self.assertEqual(t[-2:],["release","publish-operator"])
    def test_temp_failure_report_requested(self):
        p,t,s=self.invoke(case="temp-fail")
        self.assertEqual(p.returncode,1,(p,t))
        self.assertIn("native-check",t)
        self.assertNotIn("publish",t)
        self.assertIsNone(s)
    def test_render_failure_report_requested(self):
        p,t,s=self.invoke(case="render-fail")
        self.assertEqual(p.returncode,1,(p,t))
        self.assertIn("native-check",t)
        self.assertNotIn("publish",t)
        self.assertIsNone(s)
    def test_publication_failure(self):
        p,t,s=self.invoke(case="publication-fail")
        self.assertEqual(p.returncode,1,(p,t))
        self.assertIn("publish",t)
        self.assertEqual(s["summary"]["exit_code"],0)
    def test_temp_failure_no_report(self):
        p,t,s=self.invoke(case="temp-fail",report=False)
        self.assertEqual(p.returncode,0,(p,t))
        self.assertIn("native-check",t)
        self.assertIn("riepilogo storico",p.stdout)
        self.assertIsNone(s)

if __name__=="__main__":
    unittest.main(verbosity=2)

