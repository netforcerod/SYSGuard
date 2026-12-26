import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
M=runpy.run_path(str(ROOT/"usr/local/lib/sysguard/sysguard-rkhunter-config.py"))
CLI=ROOT/"usr/local/bin/sysguard-v2"

class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.etc=self.root/"etc"
        self.etc.mkdir(mode=0o700)
        self.main=self.etc/"main.conf"
        self.main.write_text("test")
        self.main.chmod(0o600)
    def verify(self,path="/etc/main.conf"):
        return M["profile_files"](path,root=str(self.root),owner=os.getuid())
    def file(self,path):
        p=self.etc/path
        p.write_text("test")
        p.chmod(0o600)
        return p
    def test_main(self):
        self.assertEqual(self.verify(),["/etc/main.conf"])
    def test_companions(self):
        self.file("rkhunter.conf.local")
        (self.etc/"rkhunter.d").mkdir(mode=0o700)
        self.file("rkhunter.d/z.conf")
        self.file("rkhunter.d/a.conf")
        self.file("rkhunter.d/ignored.txt")
        self.assertEqual(self.verify(),["/etc/main.conf","/etc/rkhunter.conf.local","/etc/rkhunter.d/a.conf","/etc/rkhunter.d/z.conf"])
    def test_symlink_local(self):
        (self.etc/"rkhunter.conf.local").symlink_to(self.main)
        with self.assertRaises((M["TrustError"],OSError)): self.verify()
    def test_symlink_directory(self):
        (self.etc/"rkhunter.d").symlink_to(self.etc,target_is_directory=True)
        with self.assertRaises((M["TrustError"],OSError)): self.verify()
    def test_bad_fragment(self):
        (self.etc/"rkhunter.d").mkdir()
        f=self.file("rkhunter.d/bad.conf")
        f.chmod(0o666)
        with self.assertRaises(M["TrustError"]): self.verify()
    def test_bad_directory(self):
        d=self.etc/"rkhunter.d"
        d.mkdir()
        d.chmod(0o777)
        with self.assertRaises(M["TrustError"]): self.verify()
    def test_missing_main(self):
        self.main.unlink()
        with self.assertRaises(OSError): self.verify()
    def test_reject_ambiguous_names(self):
        for p in ("/etc/has space.conf","/etc/rkhunter.conf.local","/etc/rkhunter.d/a.conf","/etc/../etc/main.conf"):
            with self.subTest(p=p), self.assertRaises(M["TrustError"]): self.verify(p)
    def test_space_fragment(self):
        (self.etc/"rkhunter.d").mkdir()
        self.file("rkhunter.d/a b.conf")
        with self.assertRaises(M["TrustError"]): self.verify()

class WrapperTests(unittest.TestCase):
    def run_wrapper(self, mode, scenario, expected, calls):
        source=CLI.read_text()
        names=("rkhunter_prepare_config","rkhunter_check","rkhunter_propupd")
        functions="\n".join(re.search(r"^"+n+r"\(\) \{\n.*?^\}",source,re.M|re.S).group() for n in names)
        shell=r'''
set -uo pipefail
ERRORS=0
WARNINGS=0
CONTROLS_OK=0
RKHUNTER=mock
RKHUNTER_CONF_SELECTED=/etc/custom.conf
LOG_FILE="$CASE/log"
info() { :; }
warn() { :; }
log_only() { :; }
log_append() { :; }
result_error() { ((ERRORS+=1)); }
result_ok() { ((CONTROLS_OK+=1)); }
result_warning() { ((WARNINGS+=1)); }
check_program() { return 0; }
new_temp() { REPLY="$(mktemp "$CASE/file.XXXXXX")"; }
confirm() { test "$SCENARIO" != refuse; }
rkhunter_config_metadata() { test "$1" = "$RKHUNTER_CONF_SELECTED" && test "$SCENARIO" != metabad; }
run_logged() { shift; "$@"; }
mock() {
    printf '%s\n' "$*" >> "$CASE/calls"
    case "$1" in
        --config-check)
            [[ "$*" == "--config-check --nolog --configfile /etc/custom.conf" ]] || return 99
            [[ "$SCENARIO" != confbad ]]
            ;;
        --check)
            [[ "$#" == 11 && "${10}" == --configfile && "${11}" == /etc/custom.conf ]] || return 99
            printf '%s\n' '[00:00:01] System checks summary' '[00:00:02] The system checks took: 1 second' '[00:00:03] Info: End date is today' > "$9"
            ;;
        --propupd)
            [[ "$*" == "--propupd --configfile /etc/custom.conf" ]]
            ;;
        *) return 99 ;;
    esac
}
'''
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"test.sh"
            script.write_text(shell+functions+"\n"+mode+'\nprintf "%s:%s:%s\\n" "$CONTROLS_OK" "$WARNINGS" "$ERRORS"\n')
            env=dict(os.environ,CASE=d,SCENARIO=scenario)
            r=subprocess.run(["/bin/bash",str(script)],env=env,capture_output=True,text=True,timeout=10)
            self.assertEqual(r.returncode,0,r.stderr)
            self.assertEqual(r.stdout.strip(),expected,r.stderr)
            actual=(root/"calls").read_text().splitlines() if (root/"calls").exists() else []
            self.assertEqual([x.split()[0] for x in actual],calls)
    def test_check_explicit(self):
        self.run_wrapper("rkhunter_check","ok","1:0:0",["--config-check","--check"])
    def test_bad_metadata(self):
        self.run_wrapper("rkhunter_check","metabad","0:0:1",[])
    def test_bad_native_preflight(self):
        self.run_wrapper("rkhunter_check","confbad","0:0:1",["--config-check"])
    def test_propupd_explicit(self):
        self.run_wrapper("rkhunter_propupd","ok","1:0:0",["--config-check","--config-check","--propupd"])
    def test_propupd_refused(self):
        self.run_wrapper("rkhunter_propupd","refuse","0:0:0",["--config-check"])
    def test_propupd_bad_config(self):
        self.run_wrapper("rkhunter_propupd","confbad","0:0:1",["--config-check"])

if __name__=="__main__":
    unittest.main(verbosity=2)
