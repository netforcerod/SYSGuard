import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-lynis-config.py"))
CLI=ROOT/"usr/local/bin/sysguard-v2"

class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.etc=self.root/"etc"
        self.etc.mkdir(mode=0o700)
        self.profile=self.etc/"test.prf"
        self.profile.write_text("test")
        self.profile.chmod(0o600)
    def verify(self,path="/etc/test.prf"):
        return M["verify_profile"](path,root=str(self.root),owner=os.getuid())
    def test_valid(self):
        self.assertEqual(self.verify(),"/etc/test.prf")
    def test_missing(self):
        self.profile.unlink()
        with self.assertRaises(OSError): self.verify()
    def test_symlink(self):
        self.profile.unlink()
        other=self.etc/"other.prf"; other.write_text("test")
        self.profile.symlink_to(other)
        with self.assertRaises((OSError,M["TrustError"])): self.verify()
    def test_write_permissions(self):
        self.profile.chmod(0o666)
        with self.assertRaises(M["TrustError"]): self.verify()
    def test_bad_path(self):
        for p in ("/etc/a b.prf","/etc/test.txt","/etc/../etc/test.prf","relative.prf"):
            with self.subTest(p=p), self.assertRaises(M["TrustError"]): self.verify(p)

class WrapperTests(unittest.TestCase):
    def run_wrapper(self,scenario,expected,invocations=1):
        source=CLI.read_text()
        names=("lynis_new_private_file","lynis_private_file_ok","lynis_check")
        functions="\n".join(re.search(r"^"+n+r"\(\) \{\n.*?^\}",source,re.M|re.S).group() for n in names)
        shell=r'''
set -uo pipefail
ERRORS=0
WARNINGS=0
CONTROLS_OK=0
LYNIS=mock
AWK=/usr/bin/awk
LYNIS_CONF_SELECTED=/etc/test.prf
LYNIS_REPORT="$CASE/native.dat"
LOCK_DIR="$CASE/lock"
mkdir -m 700 "$LOCK_DIR"
[[ "$SCENARIO" != badlock ]] || chmod 777 "$LOCK_DIR"
LOG_FILE="$CASE/output"
TMP_FILES=()
echo native-unchanged > "$LYNIS_REPORT"
info() { :; }
log_only() { :; }
log_append() { cat -- "$1" >> "$LOG_FILE"; }
logging_fatal() { echo "$*" >&2; exit 1; }
python_helper() {
    [[ "$1" == sysguard-lynis-log-normalize.py ]] || return 2
    shift
    /usr/bin/python3 -I "$NORMALIZER" "$@"
}
result_error() { ((ERRORS+=1)); }
result_ok() { ((CONTROLS_OK+=1)); }
result_warning() { ((WARNINGS+=1)); }
check_program() { return 0; }
new_temp() { REPLY="$(mktemp "$CASE/file.XXXXXX")"; TMP_FILES+=("$REPLY"); }
lynis_config_metadata() { test "$1" = "$LYNIS_CONF_SELECTED" && test "$SCENARIO" != metabad; }
mock() {
    echo called >> "$CASE/calls"
    printf '\033[2CDetecting OS...\033[4C[ DONE ]\n' 
    [[ "$#" == 10 && "${*:1:4}" == "audit system --quick --no-colors" &&
       "$5" == --profile && "$6" == /etc/test.prf && "$7" == --report-file &&
       "$9" == --log-file && "$8" != "${10}" &&
       "$8" == "$LOCK_DIR/"* && "${10}" == "$LOCK_DIR/"* ]] || return 99
    local report="$8" native_log="${10}" now
    now="$(date '+%Y-%m-%d %H:%M:%S')"
    [[ "$SCENARIO" != motorerror ]] || return 5
    if [[ "$SCENARIO" != empty && "$SCENARIO" != missing ]]; then
        {
          printf 'report_datetime_start=%s\nlynis_version=3.1.7\n' "$now"
          [[ "$SCENARIO" != warning ]] || printf 'warning[]=TEST-1|Warning|-|-|\n'
          printf 'report_datetime_end=%s\nhardening_index=95\ntests_executed=AUTH-9282|BOOT-5122|\ntests_skipped=\nfinish=true\n' "$now"
        } > "$report"
    fi
    if [[ "$SCENARIO" == missing ]]; then rm -f -- "$report"; fi
    if [[ "$SCENARIO" == symlink ]]; then
        rm -f -- "$report"; ln -s "$CASE/native.dat" "$report"
    fi
    if [[ "$SCENARIO" == hardlink ]]; then
        ln "$report" "$CASE/hardlink.dat"
    fi
    if [[ "$SCENARIO" == worldwrite ]]; then chmod 666 "$report"; fi
    if [[ "$SCENARIO" == wrongprofile ]]; then
        printf '[00:00:00] Reading profile/configuration /etc/test.prf.other\n' > "$native_log"
    elif [[ "$SCENARIO" != emptylog ]]; then
        printf '[00:00:00] Reading profile/configuration /etc/test.prf\n' > "$native_log"
    fi
    if [[ "$SCENARIO" == rc78 ]]; then return 78; fi
    return 0
}
'''
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"test.sh"
            script.write_text(shell+functions+'\nlynis_check\nprintf "%s:%s:%s\\n" "$CONTROLS_OK" "$WARNINGS" "$ERRORS"\n[[ "$(cat "$LYNIS_REPORT")" == native-unchanged ]] || exit 99\nfor f in "${TMP_FILES[@]}"; do rm -f -- "$f"; done\n')
            env=dict(os.environ,CASE=d,SCENARIO=scenario,LYNIS_VALIDATOR=str(ROOT/"lynis-validator.awk"),NORMALIZER=str(ROOT/"usr/local/lib/sysguard/sysguard-lynis-log-normalize.py"))
            r=subprocess.run(["/bin/bash",str(script)],env=env,capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(r.stdout.strip(),expected,r.stderr)
            n=len((root/"calls").read_text().splitlines()) if (root/"calls").exists() else 0
            self.assertEqual(n,invocations)
            if invocations:
                logged=(root/"output").read_bytes()
                self.assertIn(b"  Detecting OS...    [ DONE ]\n",logged)
                self.assertNotIn(b"\x1b",logged)
            self.assertEqual(list((root/"lock").iterdir()),[])
    def test_happy(self): self.run_wrapper("ok","1:0:0")
    def test_warning(self): self.run_wrapper("warning","0:1:0")
    def test_rc78(self): self.run_wrapper("rc78","0:1:0")
    def test_bad_metadata(self): self.run_wrapper("metabad","0:0:1",0)
    def test_bad_lock(self): self.run_wrapper("badlock","0:0:1",0)
    def test_missing_report(self): self.run_wrapper("missing","0:0:1")
    def test_empty_report(self): self.run_wrapper("empty","0:0:1")
    def test_wrong_profile(self): self.run_wrapper("wrongprofile","0:0:1")
    def test_empty_log(self): self.run_wrapper("emptylog","0:0:1")
    def test_symlink(self): self.run_wrapper("symlink","0:0:1")
    def test_hardlink(self): self.run_wrapper("hardlink","0:0:1")
    def test_worldwrite(self): self.run_wrapper("worldwrite","0:0:1")
    def test_engine_error(self): self.run_wrapper("motorerror","0:0:1")

if __name__=="__main__":
    unittest.main(verbosity=2)
