#!/usr/bin/python3
"""Suite offline: nessun accesso alla rete o scansione reale."""
from pathlib import Path
import runpy
import tempfile
import unittest

m = runpy.run_path(str(Path(__file__).with_name("sysguard-oval-coverage.py")))
D = m["DEF"][:-1]
L = m["LINUX"][:-1]
XML = f"""<oval_definitions xmlns="{D}" xmlns:l="{L}">
<definitions>
  <definition id="d1" class="vulnerability"><criteria>
    <criterion test_ref="t1"/><criterion test_ref="t2"/>
    <criterion test_ref="t1"/><extend_definition definition_ref="d4"/>
  </criteria></definition>
  <definition id="d2" class="patch"><criteria><criterion test_ref="t1"/></criteria></definition>
  <definition id="d3" class="vulnerability"><criteria><criterion test_ref="t3"/><criterion test_ref="t4"/></criteria></definition>
  <definition id="d4" class="inventory"><criteria><criterion test_ref="t5"/></criteria></definition>
</definitions>
<tests>
  <l:dpkginfo_test id="t1"><l:object object_ref="o1"/></l:dpkginfo_test>
  <l:dpkginfo_test id="t2"><l:object object_ref="o1"/></l:dpkginfo_test>
  <l:dpkginfo_test id="t3"><l:object object_ref="o2"/></l:dpkginfo_test>
  <l:dpkginfo_test id="t4"><l:object object_ref="missing"/></l:dpkginfo_test>
  <l:dpkginfo_test id="t5"><l:object object_ref="o3"/></l:dpkginfo_test>
</tests>
<objects>
  <l:dpkginfo_object id="o1"><l:name>linux</l:name></l:dpkginfo_object>
  <l:dpkginfo_object id="o2"><l:name operation="pattern match">php.*</l:name></l:dpkginfo_object>
  <l:dpkginfo_object id="o3"><l:name>libc6</l:name></l:dpkginfo_object>
</objects>
</oval_definitions>"""


def idx(xml=XML):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)/"feed.xml"
        path.write_text(xml)
        return m["index_feed"](path)


def row(name="linux-perf",arch="amd64",version="6.12",source="linux",sv="6.12"):
    return (name,arch,version,source,sv)


class CoverageTests(unittest.TestCase):
    def test_inventory(self):
        self.assertEqual(m["parse_inventory"]("ii \tlinux-perf\tamd64\t6.12\tlinux\t6.12\n"),[row()])
    def test_held(self):
        self.assertEqual(m["parse_inventory"]("hi \tlinux-perf\tamd64\t6.12\tlinux\t6.12\n"),[row()])
    def test_removed_ignored(self):
        self.assertEqual(m["parse_inventory"]("rc \told\tamd64\t1\told\t1\nii \tlinux-perf\tamd64\t6.12\tlinux\t6.12\n"),[row()])
    def test_empty(self):
        with self.assertRaises(ValueError): m["parse_inventory"]("")
    def test_bad_row(self):
        with self.assertRaises(ValueError): m["parse_inventory"]("ii \tname")
    def test_duplicate(self):
        with self.assertRaises(ValueError): m["parse_inventory"]("ii \tlinux-perf\tamd64\t6.12\tlinux\t6.12\n"*2)
    def test_multiarc(self):
        txt="ii \tlinux-perf\tamd64\t6.12\tlinux\t6.12\nii \tlinux-perf\ti386\t6.12\tlinux\t6.12"
        self.assertEqual(len(m["parse_inventory"](txt)),2)
    def test_criteria_dedup(self):
        index, _ = idx()
        self.assertEqual(dict(index["linux"]),{"vulnerability":1,"patch":1})
    def test_unresolved_selector(self):
        index, meta=idx()
        self.assertNotIn("php.*",index)
        self.assertEqual(meta["unresolved_objects"],1)
        self.assertEqual(meta["unresolved_tests"],2)
    def test_indirect(self):
        _, meta=idx()
        self.assertEqual(meta["indirect_refs"],1)
    def test_source_mismatch(self):
        index,_=idx()
        self.assertEqual(m["coverage"]([row()],index)[0][5:],("SOURCE_NAME_MISMATCH",0,2))
    def test_direct(self):
        index,_=idx()
        self.assertEqual(m["coverage"]([row("libc6",source="glibc")],index)[0][5:],("DIRECT_OBJECT",1,0))
    def test_no_match(self):
        index,_=idx()
        self.assertEqual(m["coverage"]([row("php8.2-common",source="php8.2")],index)[0][5:],("NO_DIRECT_OBJECT",0,0))
    def test_signed_source_not_guessed(self):
        index,_=idx()
        self.assertEqual(m["coverage"]([row("linux-image-amd64",source="linux-signed-amd64")],index)[0][5],"NO_DIRECT_OBJECT")
    def test_var_selector(self):
        _, meta=idx(XML.replace('operation="pattern match"','var_ref="v1"'))
        self.assertEqual(meta["unresolved_objects"],1)
    def test_dup_def(self):
        with self.assertRaises(ValueError): idx(XML.replace('id="d2"','id="d1"'))
    def test_bad_xml(self):
        with self.assertRaises(m["ExpatError"]): idx(XML[:-3])
    def test_no_direct(self):
        with self.assertRaises(ValueError): idx(XML.replace("<l:name>linux","<l:name var_ref='v'>linux").replace("<l:name>libc6","<l:name var_ref='v'>libc6"))
    def test_unlinked_object_not_counted(self):
        index,_=idx(XML.replace("</objects>",'<l:dpkginfo_object id="o4"><l:name>unused</l:name></l:dpkginfo_object></objects>'))
        self.assertNotIn("unused",index)
    def test_exact_name(self):
        index,_=idx()
        self.assertEqual(m["coverage"]([row("linux-other",source="other")],index)[0][5],"NO_DIRECT_OBJECT")
    def test_empty_source_rejected(self):
        with self.assertRaises(ValueError): m["parse_inventory"]("ii \tlinux-perf\tamd64\t6.12\t\t6.12")
    def test_alias_absent(self):
        index,_=idx()
        result=m["alias_status"](m["coverage"]([row()],index))
        self.assertEqual(result,{("linux-perf","amd64"):"ALIAS_ABSENT"})
    def test_alias_same_source_version(self):
        index,_=idx()
        result=m["alias_status"](m["coverage"]([row(),row("linux")],index))
        self.assertEqual(result,{("linux-perf","amd64"):"ALIAS_SAME_SOURCE_VERSION"})
    def test_alias_different_version(self):
        index,_=idx()
        result=m["alias_status"](m["coverage"]([row(),row("linux",version="6.1",sv="6.1")],index))
        self.assertEqual(result,{("linux-perf","amd64"):"ALIAS_PRESENT_DIFFERENT_SOURCE_OR_VERSION"})
    def test_alias_different_source(self):
        index,_=idx()
        result=m["alias_status"](m["coverage"]([row(),row("linux",source="other")],index))
        self.assertEqual(result,{("linux-perf","amd64"):"ALIAS_PRESENT_DIFFERENT_SOURCE_OR_VERSION"})
    def test_alias_direct_ignored(self):
        index,_=idx()
        result=m["alias_status"](m["coverage"]([row("linux")],index))
        self.assertEqual(result,{})
    def test_set_filtered(self):
        index, meta=idx(XML.replace("<l:name>linux</l:name>","<l:name>linux</l:name><l:filter>some-state</l:filter>"))
        self.assertNotIn("linux",index)
        self.assertEqual(meta["unresolved_objects"],2)


if __name__=="__main__":
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(CoverageTests)
    result=unittest.TextTestRunner(verbosity=2,stream=__import__("sys").stdout).run(suite)
    bad=len(result.failures)+len(result.errors)
    print("="*60)
    print(f"TEST SUPERATI: {result.testsRun-bad}\nTEST FALLITI:  {bad}\nTEST TOTALI:   {result.testsRun}")
    print("="*60)
    raise SystemExit(not result.wasSuccessful())
