"""Integration with simulated audit functions only."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
CLI=ROOT/"usr/local/bin/sysguard-v2"
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-audit-plan.py"))
MODULE=M["ModulePlan"]

class DispatcherTests(unittest.TestCase):
    def execute(self,command,modules=(),fail=False,feed=False,env_extra=None):
        source=CLI.read_text()
        assert source.rstrip().endswith('main "$@"')
        source=source.rstrip()[:-len('main "$@"')]
        mock=r'''
require_root() { echo ROOT; }
acquire_lock() { echo LOCK; }
cleanup() { :; }
init_log() { echo LOG; }
section_heading() { :; }
log_only() { :; }
info() { :; }
log() { :; }
ok() { :; }
warn() { :; }
error() { :; }
result_ok() { ((CONTROLS_OK+=1)); }
result_warning() { ((WARNINGS+=1)); }
result_error() { echo "ERROR:$*"; ((ERRORS+=1)); }
summary() { :; }
python_helper() {
    case "$2" in
      --validate) echo VALIDATE; return 0 ;;
      --operational-transport)
        [[ "$FAIL" != yes ]] || return 1
        cat -- "$PLAN"
        ;;
      *) return 99 ;;
    esac
}
module_dispatch() {
    echo "CALL:$1:$2:$4:${*:5}"
    shift 3
    "$@"
}
aide_config_check() { echo LEGACYCONF; return 0; }
aide_check() { echo LEGACYCHECK; ((CONTROLS_OK+=1)); }
aide_init() { echo LEGACYINIT; }
aide_profile_operation() { echo "PROFILE:$1:$AIDE_CONF_SELECTED"; ((CONTROLS_OK+=1)); }
rkhunter_check() { echo "RKHUNTER:$RKHUNTER_CONF_SELECTED"; ((CONTROLS_OK+=1)); }
lynis_check() { echo "LYNIS:$LYNIS_CONF_SELECTED"; ((CONTROLS_OK+=1)); }
vulnerability_dispatch() { echo "VULN:$2:$ALLOW_DEBIAN_TIME_COMPAT"; ((CONTROLS_OK+=1)); }
LOCK_DIR="$CASE"
main "$@"
'''
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"mock.sh"
            plan=root/"plan"
            script.write_text(source+mock)
            config=M["AuditPlan"](command,feed,"available",tuple(modules))
            decisions=[SimpleNamespace(module=mod,status="ELIGIBLE",blockers=(),advisories=())
                       for mod in ("aide","rkhunter","lynis","debsecan","oval")]
            plan.write_bytes(M["operational_transport"](config,SimpleNamespace(decisions=decisions),"debsecan"))
            env=dict(os.environ,CASE=d,PLAN=str(plan),FAIL="yes" if fail else "no",**(env_extra or {}))
            r=subprocess.run(["/bin/bash",str(script),command],env=env,capture_output=True,text=True,timeout=10)
            return r.returncode,r.stdout,r.stderr

    def native(self):
        return [MODULE("aide","default","legacy",None,"LEGACY_DELEGATED","optional"),
            MODULE("rkhunter","default","native",None,"NATIVE_DELEGATED","optional"),
            MODULE("lynis","default","native",None,"NATIVE_DELEGATED","optional")]
    def alternative(self,mod,path):
        return MODULE(mod,"cli","path",path,"ALTERNATE_METADATA_STATE_OK","required")
    def test_default_offline(self):
        rc,out,err=self.execute("--offline",self.native())
        self.assertEqual(rc,0,err)
        self.assertIn("LEGACYCONF\nLEGACYCHECK",out)
        self.assertIn("CALL:optional:rkhunter:rkhunter_check:",out)
        self.assertIn("LYNIS:\n",out)
        self.assertNotIn("VULN:",out)
    def test_explicit_combined(self):
        mods=[self.alternative("aide","/etc/aide/test.conf"),self.alternative("rkhunter","/etc/rkhunter.conf"),self.alternative("lynis","/etc/test.prf")]
        rc,out,err=self.execute("--check",mods)
        self.assertEqual(rc,0,err)
        for token in ("CALL:required:AIDE","PROFILE:check:/etc/aide/test.conf","RKHUNTER:/etc/rkhunter.conf","LYNIS:/etc/test.prf","VULN:auto:0"):
            self.assertIn(token,out)
        self.assertNotIn("LEGACY",out)
        self.assertLess(out.index("LOCK"),out.index("PROFILE:"))
    def test_global_failure(self):
        rc,out,err=self.execute("--check",self.native(),fail=True)
        self.assertEqual(rc,1,err)
        self.assertIn("nessuno scanner avviato",out)
        self.assertNotIn("CALL:",out)
        self.assertNotIn("VULN:",out)
    def test_environment_not_override(self):
        rc,out,err=self.execute("--offline",self.native(),env_extra={"AIDE_CONF_SELECTED":"/evil","LYNIS_CONF_SELECTED":"/evil","RKHUNTER_CONF_SELECTED":"/evil"})
        self.assertEqual(rc,0,err)
        self.assertNotIn("/evil",out)
    def test_vuln_compat(self):
        rc,out,err=self.execute("--vulnerabilities-all",feed=True)
        self.assertEqual(rc,0,err)
        self.assertIn("VULN:all:1",out)
        self.assertNotIn("CALL:",out)
    def test_aide_routes(self):
        for op in ("init","update","compare","promote"):
            with self.subTest(op=op):
                rc,out,err=self.execute("--"+op,[self.alternative("aide","/etc/test.conf")])
                self.assertEqual(rc,0,err)
                self.assertIn("PROFILE:"+op+":/etc/test.conf",out)
    def test_legacy_init(self):
        rc,out,err=self.execute("--init",self.native()[:1])
        self.assertEqual(rc,0,err)
        self.assertIn("LEGACYINIT",out)

    def test_semantic_global_preflight(self):
        plan=M["AuditPlan"]("--check",False,"available",tuple(
            self.alternative(mod,path) for mod,path in
            (("aide","/etc/test.conf"),("rkhunter","/etc/rkhunter.conf"),("lynis","/etc/test.prf"))))
        with patch("subprocess.run") as run:
            run.return_value.returncode=0
            M["semantic"](plan)
            self.assertEqual(run.call_count,2)
            commands=[c.args[0] for c in run.call_args_list]
            self.assertIn("--config-check",commands[0])
            self.assertIn("--nolog",commands[1])
            run.return_value.returncode=1
            with self.assertRaises(M["PlanError"]): M["semantic"](plan)

    def test_inherited_fd(self):
        # No actual production lock is touched: synthetic fd inheritance.
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"lock"
            r=subprocess.run(["/bin/bash","-c",'exec {fd}>"$1"; /usr/bin/python3 -c \'import os,sys; os.fstat(int(sys.argv[1]))\' "$fd"',"bash",str(p)],capture_output=True)
            self.assertEqual(r.returncode,0,r.stderr)

if __name__=="__main__":
    unittest.main(verbosity=2)
