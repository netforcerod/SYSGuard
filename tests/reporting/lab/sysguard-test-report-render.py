#!/usr/bin/python3
import copy
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import unittest

HERE=Path(__file__).resolve().parent
R=runpy.run_path(str(HERE/"sysguard-report-render.py"))
D=runpy.run_path(str(HERE/"sysguard-demo-report.py"))
ANSI=re.compile(rb"\x1b\[[0-9;]*m")
def fixture(name):
    return json.loads((HERE/("EXAMPLE-"+name+".json")).read_text())

class TestRender(unittest.TestCase):
    def demo(self,name,mode,**env):
        return subprocess.run([sys.executable,"-I",str(HERE/"sysguard-demo-report.py"),"--scenario",name,"--color",mode],
            env=dict(os.environ,**env),capture_output=True,check=True)
    def test_plain_no_escape(self):
        for scenario in ("offline","online","error"):
            self.assertNotIn("\x1b",R["plain"](fixture(scenario)))
    def test_colors_preserve_text(self):
        for scenario in ("offline","online","error"):
            raw=self.demo(scenario,"always",TERM="xterm-256color").stdout
            plain=self.demo(scenario,"never",TERM="xterm-256color").stdout
            self.assertEqual(ANSI.sub(b"",raw),plain)
    def test_green(self):
        self.assertIn(b"\x1b[1;92mAIDE",self.demo("offline","always").stdout)
    def test_yellow(self):
        self.assertIn(b"\x1b[93mrkhunter",self.demo("offline","always").stdout)
    def test_cyan(self):
        self.assertIn(b"\x1b[1;96mRIEPILOGO",self.demo("offline","always").stdout)
    def test_cyan_rules(self):
        for scenario in ("offline","online","error"):
            raw=self.demo(scenario,"always").stdout
            plain=self.demo(scenario,"never").stdout
            for line in plain.splitlines():
                if line in (b"="*68,b"-"*68):
                    self.assertIn(b"\x1b[1;96m"+line+b"\x1b[0m\n",raw)
                    self.assertEqual(raw.count(b"\x1b[1;96m"+line+b"\x1b[0m\n"),plain.count(line+b"\n"))
    def test_orange(self):
        self.assertIn(b"\x1b[38;5;208mOpenSCAP OVAL",self.demo("online","always",TERM="xterm-256color").stdout)
    def test_orange_fallback(self):
        raw=self.demo("online","always",TERM="xterm",COLORTERM="").stdout
        self.assertIn(b"\x1b[93mOpenSCAP",raw)
        self.assertIn(b"[WARNING] [RESERVE]",raw)
    def test_error(self):
        self.assertIn(b"\x1b[31mAUDIT TERMINATO CON ERRORI",self.demo("error","always").stdout)
    def test_auto_pipe(self):
        self.assertNotIn(b"\x1b",self.demo("online","auto",TERM="xterm-256color").stdout)
    def test_no_color_policy(self):
        self.assertFalse(D["policy"]("auto",{"NO_COLOR":"1","TERM":"xterm"},True)[0])
        self.assertTrue(D["policy"]("always",{"NO_COLOR":"1","TERM":"dumb"},False)[0])
    def test_never(self):
        self.assertFalse(D["policy"]("never",{"TERM":"xterm"},True)[0])
    def test_auto_tty(self):
        self.assertTrue(D["policy"]("auto",{"TERM":"xterm"},True)[0])
        self.assertFalse(D["policy"]("auto",{"TERM":"dumb"},True)[0])
    def test_offline(self):
        x=R["plain"](fixture("offline"))
        self.assertEqual(x.count("[NOT_REQUESTED]"),3)
        self.assertIn("Hardening index: 96/100",x)
        self.assertIn("Codice uscita audit: 10",x)
    def test_reserve_and_warning(self):
        x=R["plain"](fixture("online"))
        self.assertIn("[WARNING] [RESERVE]",x)
        self.assertIn("CVE complessive: 11",x)
    def test_error_not_run(self):
        x=R["plain"](fixture("error"))
        self.assertEqual(x.count("[NOT_RUN]"),6)
        self.assertIn("Codice uscita audit: 1",x)
        self.assertIn("Copertura incompleta",x)
    def test_null(self):
        x=fixture("offline")
        x["records"][2]["metrics"]["hardening_index"]=None
        self.assertIn("Hardening index: n/d",R["plain"](x))
    def test_absent(self):
        x=fixture("offline")
        del x["records"][2]["metrics"]["hardening_index"]
        self.assertNotIn("Hardening index",R["plain"](x))
    def test_tampering(self):
        x=fixture("offline")
        x["summary"]["exit_code"]=0
        with self.assertRaises(R["ContractError"]): R["plain"](x)
    def test_wrong_counter_type(self):
        x=fixture("offline")
        x["summary"]["counters"]["errors"]=False
        with self.assertRaises(R["ContractError"]): R["plain"](x)
    def test_ansi_injected(self):
        x=fixture("offline")
        x["records"][0]["reason"]="\x1b[31mbad"
        with self.assertRaises(R["ContractError"]): R["plain"](x)
    def test_no_mutation(self):
        x=fixture("online")
        before=copy.deepcopy(x)
        R["plain"](x)
        self.assertEqual(x,before)
    def test_fixture_label(self):
        for scenario in ("offline","online","error"):
            self.assertIn(b"NON E UN AUDIT REALE",self.demo(scenario,"never").stdout)
    def test_order_and_style(self):
        rows=R["lines"](fixture("online"))
        self.assertEqual([kind for kind,text in rows if text.startswith("Correlazione CVE")],["ok"])
        self.assertEqual([kind for kind,text in rows if text.startswith("AIDE ")],["info"])
if __name__=="__main__":
    unittest.main(verbosity=2)
