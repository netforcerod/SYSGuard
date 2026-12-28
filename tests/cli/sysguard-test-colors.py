"""Presentation fixtures, including a real pseudo-terminal. No live audit."""
import errno
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import sys
import tempfile
import time
import unittest

ROOT=Path(__file__).resolve().parents[2]
CLI=ROOT/"usr/local/bin/sysguard-v2"
ESC=b"\x1b"
ANSI=re.compile(rb"\x1b\[[0-9;]*m")
MOCK=r'''
LOG_FILE="$CASE/test.log"
LOCK_DIR="$CASE"
require_root() { printf ROOT > "$CASE/gate"; }
acquire_lock() { :; }
init_log() { : > "$LOG_FILE"; }
cleanup() { :; }
python_helper() {
    [[ "$1" == sysguard-audit-plan.py && "$2" == --validate ]] || return 99
    shift 2
    printf '%s\0' "$@" > "$CASE/args"
}
load_audit_plan() { :; }
offline_check() {
    if [[ "$MOCK_STATE" == fatal ]]; then logging_fatal "errore simulato"; fi
    banner_line "============================================================"
    banner_line "SYSGuard v${VERSION} - AVVIO"
    banner_line "============================================================"
    section_heading "CONTROLLO INTEGRITA' AIDE"
    section_heading "AIDE MULTIPROFILO: CHECK" 0
    result_ok "File verificati %s"
    info "Messaggio neutro"
    case "$MOCK_STATE" in
        warn|both|error) result_warning "Differenze" ;;
    esac
    case "$MOCK_STATE" in
        reserve|both|error)
            (( FEED_WARNINGS += 1 ))
            reserve "Attendibilita temporale con riserva"
            ;;
    esac
    case "$MOCK_STATE" in
        skip|error) result_skipped "Modulo opzionale non disponibile" ;;
    esac
    if [[ "$MOCK_STATE" == error ]]; then result_error "Errore simulato"; fi
    run_logged "$CASE/raw" /bin/bash -c 'printf "%s\n" "RAW %s"; exit 7'
    printf '%s' "$?" > "$CASE/native_status"
    summary
}
main "$@"
'''
class ColorTests(unittest.TestCase):
    def execute(self,*args,tty=False,term="xterm-256color",no_color=None,state="error",colorterm=None):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            script=root/"mock.sh"
            source=CLI.read_text().rstrip()
            assert source.endswith('main "$@"')
            script.write_text(source[:-len('main "$@"')]+MOCK)
            env=dict(os.environ,CASE=d,TERM=term,MOCK_STATE=state)
            env.pop("NO_COLOR",None)
            env.pop("COLORTERM",None)
            if colorterm is not None: env["COLORTERM"]=colorterm
            env.pop("BASH_ENV",None)
            if no_color is not None: env["NO_COLOR"]=no_color
            argv=["/bin/bash","--noprofile","--norc",str(script),"--offline",*args]
            if tty:
                master,slave=pty.openpty()
                try:
                    p=subprocess.Popen(argv,env=env,stdout=slave,stderr=subprocess.PIPE)
                    os.close(slave);slave=None
                    data=bytearray()
                    deadline=time.monotonic()+10
                    while True:
                        if time.monotonic()>=deadline:
                            p.kill();self.fail("Timeout PTY")
                        if not select.select([master],[],[],0.1)[0]:
                            continue
                        try:
                            chunk=os.read(master,65536)
                        except OSError as e:
                            if e.errno==errno.EIO: break
                            raise
                        if not chunk: break
                        data.extend(chunk)
                    _,err=p.communicate(timeout=5)
                    out=bytes(data).replace(b"\r\n",b"\n")
                    rc=p.returncode
                finally:
                    os.close(master)
                    if slave is not None: os.close(slave)
            else:
                p=subprocess.run(argv,env=env,capture_output=True,timeout=10)
                out,err,rc=p.stdout,p.stderr,p.returncode
            evidence={f.name:f.read_bytes() for f in root.iterdir() if f.name!="mock.sh"}
            return rc,out,err,evidence
    def test_auto_pipe(self):
        rc,out,_,e=self.execute()
        self.assertEqual(rc,1);self.assertNotIn(ESC,out);self.assertNotIn(ESC,e["test.log"])
    def test_auto_tty(self):
        rc,out,_,e=self.execute(tty=True)
        self.assertEqual(rc,1);self.assertIn(ESC,out);self.assertNotIn(ESC,e["test.log"])
    def test_four_colors_and_resets(self):
        _,out,_,_=self.execute("--color=always")
        for code,line in (("1;92",b"[OK] File verificati %s"),(93,b"[WARNING] Differenze"),(31,b"[ERROR] Errore simulato"),("1;96",b"CONTROLLO INTEGRITA' AIDE"),("1;96",b"AIDE MULTIPROFILO: CHECK")):
            self.assertIn(b"\x1b["+str(code).encode()+b"m"+line+b"\x1b[0m\n",out)
        self.assertIn(b"\n[INFO] Messaggio neutro\n",out)
    def test_frames_and_legacy_log(self):
        _,out,_,e=self.execute("--color=always")
        cyan=lambda line:b"\x1b[1;96m"+line+b"\x1b[0m"
        border=b"-"*60
        eq=b"="*60
        title=b"CONTROLLO INTEGRITA' AIDE"
        self.assertIn(b"\n".join(map(cyan,(border,title,border)))+b"\n",out)
        self.assertIn(b"\n".join(map(cyan,(border,b"AIDE MULTIPROFILO: CHECK",border)))+b"\n",out)
        self.assertEqual(out.count(cyan(eq)),5)
        self.assertNotIn(b"[INFO] "+border,out)
        self.assertNotIn(b"[INFO] "+title,out)
        clean=re.sub(rb"^\[[0-9-]+ [0-9:]+\] ",b"",e["test.log"],flags=re.M)
        self.assertIn(b"\n".join(b"[INFO] "+x for x in (border,title,border))+b"\n",clean)
        self.assertIn(b"[INFO] AIDE MULTIPROFILO: CHECK\n",clean)
        self.assertEqual(clean.count(b"[INFO] "+border+b"\n"),2)
        self.assertNotIn(ESC,clean)
    def test_never_tty(self):
        self.assertNotIn(ESC,self.execute("--color=never",tty=True)[1])
    def test_no_color_tty(self):
        self.assertNotIn(ESC,self.execute(tty=True,no_color="1")[1])
    def test_empty_no_color(self):
        self.assertIn(ESC,self.execute(tty=True,no_color="")[1])
    def test_dumb(self):
        self.assertNotIn(ESC,self.execute(tty=True,term="dumb")[1])
    def test_explicit_overrides_environment(self):
        self.assertIn(ESC,self.execute("--color=always",tty=False,no_color="1",term="dumb")[1])
    def test_plain_content_equivalent(self):
        a=self.execute("--color=always")
        b=self.execute("--color=never")
        normalize_path=lambda x:re.sub(rb"Log: [^\n]+/test\.log",b"Log: <fixture>/test.log",x)
        self.assertEqual(normalize_path(ANSI.sub(b"",a[1])),normalize_path(b[1]))
        strip_time=lambda x:re.sub(rb"^\[[0-9-]+ [0-9:]+\] ",b"",x,flags=re.M)
        self.assertEqual(normalize_path(strip_time(a[3]["test.log"])),normalize_path(strip_time(b[3]["test.log"])))
    def test_raw_native_output_and_rc(self):
        _,out,_,e=self.execute("--color=always")
        self.assertEqual(e["raw"],b"RAW %s\n")
        self.assertEqual(e["native_status"],b"7")
        self.assertIn(b"\nRAW %s\n",out)
        self.assertNotIn(ESC,e["test.log"])
    def test_forwarded_arguments(self):
        _,_,_,e=self.execute("--conf-aide=legacy","--color=always","--conf-lynis=default")
        self.assertEqual(e["args"],b"--offline\0--conf-aide=legacy\0--conf-lynis=default\0")
    def test_invalid_before_gate(self):
        for args in (("--color",),("--color=bad",),("--color=",),("--color=auto","--color=never")):
            with self.subTest(args=args):
                rc,out,err,e=self.execute(*args)
                self.assertEqual(rc,2);self.assertNotIn("gate",e);self.assertNotIn("test.log",e)
                self.assertIn(b"[ERROR]",err)
    def test_exit_codes(self):
        for state,want in (("ok",0),("warn",10),("error",1)):
            for mode in ("--color=always","--color=never"):
                with self.subTest(state=state,mode=mode): self.assertEqual(self.execute(mode,state=state)[0],want)
    def test_inherited_color_flag_ignored(self):
        from unittest.mock import patch
        with patch.dict(os.environ,{"COLOR_STDOUT":"1","COLOR_STDERR":"1"}):
            self.assertNotIn(ESC,self.execute()[1])
    def test_fatal_stderr(self):
        a=self.execute("--color=always",state="fatal")
        b=self.execute("--color=never",state="fatal")
        self.assertEqual((a[0],b[0]),(1,1))
        self.assertIn(b"\x1b[31m[ERROR]",a[2])
        self.assertEqual(ANSI.sub(b"",a[2]),b[2])
    def test_orange_256(self):
        rc,out,_,e=self.execute("--color=always",state="reserve")
        self.assertEqual(rc,10)
        self.assertIn(b"\x1b[38;5;208m[RESERVE] Attendibilita temporale con riserva\x1b[0m",out)
        self.assertIn(b"Avvisi:               0",out)
        self.assertIn(b"Avvisi attendibilita feed: 1",out)
        self.assertIn(b"[RESERVE] Audit terminato con riserva",out)
        self.assertNotIn(ESC,e["test.log"])
    def test_orange_fallback(self):
        rc,out,_,_=self.execute("--color=always",term="xterm",state="reserve")
        self.assertEqual(rc,10)
        self.assertIn(b"\x1b[93m[RESERVE]",out)
        self.assertNotIn(b"\x1b[38;5;208m",out)
    def test_truecolor_advertisement(self):
        _,out,_,_=self.execute("--color=always",term="xterm",colorterm="truecolor",state="reserve")
        self.assertIn(b"\x1b[38;5;208m[RESERVE]",out)
    def test_skip_reserve(self):
        rc,out,_,e=self.execute("--color=always",state="skip")
        self.assertEqual(rc,10)
        self.assertIn(b"\x1b[38;5;208m[SKIP]",out)
        self.assertIn(b"\x1b[38;5;208m[RESERVE] Audit parziale",out)
        self.assertIn(b"Moduli saltati:       1",e["test.log"])
    def test_findings_and_reserves(self):
        rc,out,_,_=self.execute("--color=always",state="both")
        self.assertEqual(rc,10)
        self.assertIn(b"\x1b[93m[WARNING]",out)
        self.assertIn(b"\x1b[38;5;208m[RESERVE]",out)
        self.assertIn(b"Avvisi:               1",out)
    def test_error_priority(self):
        rc,out,_,_=self.execute("--color=always",state="error")
        self.assertEqual(rc,1)
        self.assertIn(b"\x1b[31m[ERROR] Audit terminato con errori.",out)
        self.assertNotIn(b"[RESERVE] Audit parziale",out)
    def test_plain_reserve_label(self):
        rc,out,_,_=self.execute("--color=never",state="reserve")
        self.assertEqual(rc,10)
        self.assertNotIn(ESC,out)
        self.assertIn(b"[RESERVE]",out)
    def test_completion(self):
        c=ROOT/"usr/local/share/bash-completion/completions/sysguard-v2"
        r=subprocess.run(["/bin/bash","-c",'source "$1"; COMP_WORDS=(sysguard-v2 --offline --color=); COMP_CWORD=2; _sysguard_v2; printf "%s\\n" "${COMPREPLY[@]}"',"bash",str(c)],capture_output=True)
        self.assertEqual(r.stdout.splitlines(),[b"--color=auto",b"--color=always",b"--color=never"])
    def test_help(self):
        r=subprocess.run(["/bin/bash",str(CLI),"--help","--color=never"],capture_output=True)
        self.assertEqual(r.returncode,0)
        self.assertIn(b"--color=auto|always|never",r.stdout)
if __name__=="__main__":
    if sys.argv[1:]==["--demo"]:
        enabled=sys.stdout.isatty() and not os.getenv("NO_COLOR") and os.getenv("TERM","dumb")!="dumb"
        mode="--color=always" if enabled else "--color=never"
        print("=== DEMO SIMULATA: nessuno scanner avviato ===",flush=True)
        rc,out,err,files=ColorTests().execute(mode,term=os.getenv("TERM","dumb"),colorterm=os.getenv("COLORTERM"))
        sys.stdout.buffer.write(out)
        sys.stdout.flush()
        clean=rc==1 and ESC not in files["test.log"] and ESC not in files["raw"]
        print("=== DEMO: "+("log senza ANSI, esiti simulati" if clean else "anomalia") +" ===")
        sys.exit(0 if clean else 1)
    unittest.main(verbosity=2)
