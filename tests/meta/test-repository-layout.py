#!/usr/bin/python3
"""Read-only development layout checks; no scanner, deploy or package install."""
from pathlib import Path, PurePosixPath
import re
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "tests"

def test_like(name):
    return name.startswith(("sysguard-test-", "sysguard-run-", "test-")) or name in {
        "run-config-tests.py", "run-historical-regression.py"
    }

def files_under(directory):
    return [p for p in directory.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts
            and p.suffix not in {".pyc", ".pyo"}]

class LayoutTests(unittest.TestCase):
    def test_root_is_clean(self):
        self.assertEqual([p.name for p in ROOT.iterdir()
                          if p.is_file() and test_like(p.name)], [])

    def test_no_tests_in_operational_trees(self):
        for directory in ("usr", "packaging", "deploy"):
            with self.subTest(directory=directory):
                self.assertEqual([str(p.relative_to(ROOT))
                                  for p in files_under(ROOT / directory)
                                  if test_like(p.name)], [])

    def test_retired_labs_empty(self):
        for directory in ("dependency-lab", "report-lab",
                          "vulnerability-lab", "historical"):
            with self.subTest(directory=directory):
                self.assertEqual(files_under(ROOT / directory), [])

    def test_aggregate_targets(self):
        gate = runpy.run_path(str(TESTS / "run-all.py"))
        entries = [*gate["REQUIRED"], gate["OPTIONAL"]]
        paths = [entry[1] for entry in entries]
        self.assertEqual(len(paths), len(set(paths)))
        for path in paths:
            with self.subTest(path=path):
                relative = PurePosixPath(path)
                self.assertFalse(relative.is_absolute())
                self.assertNotIn("..", relative.parts)
                self.assertEqual(relative.parts[0], "tests")
                file = ROOT / relative
                self.assertTrue(file.is_file() and not file.is_symlink())
                self.assertTrue(file.resolve().is_relative_to(TESTS.resolve()))

    def test_suite_inventory(self):
        for name in ("aide", "cli", "configuration", "dependencies", "deploy",
                     "documentation", "historical", "lynis", "meta", "packaging",
                     "platform", "reporting", "rkhunter", "vulnerability"):
            with self.subTest(name=name):
                self.assertTrue(files_under(TESTS / name))

    def test_payload_excludes_tests(self):
        for name in ("DEV-PAYLOAD.sha256", "PAYLOAD.sha256", "MAN-PAYLOAD.sha256"):
            for line in (ROOT / name).read_text().splitlines():
                path = line.split("  ", 1)[1]
                self.assertFalse(path.startswith("tests/"), path)
                self.assertFalse(test_like(PurePosixPath(path).name), path)
        for name in ("DEV-DEPLOY-MANIFEST.tsv", "DEPLOY-MANIFEST.tsv", "MAN-DEPLOY.tsv"):
            for line in (ROOT / name).read_text().splitlines()[1:]:
                path = line.split("\t", 1)[0]
                self.assertFalse(path.startswith("tests/"), path)
                self.assertFalse(test_like(PurePosixPath(path).name), path)

    def test_reuse_explicit_test_annotations(self):
        text = (ROOT / "REUSE.toml").read_text()
        entries = re.findall(r'^\s*"(tests/[^"]+)",\s*$', text, re.M)
        self.assertEqual(len(entries), len(set(entries)))
        actual = {p.relative_to(ROOT).as_posix() for p in files_under(TESTS)}
        self.assertEqual(set(entries), actual)

    def test_ci_entry_points(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for path in ("tests/meta/test-repository-layout.py", "tests/run-all.py",
                     "tests/documentation/test-manuals.py"):
            self.assertIn("/usr/bin/python3 -I " + path, workflow)
        self.assertIn("tests/documentation/test-manuals.py --require-render", workflow)
        self.assertNotIn("sysguard-run-consolidation.py", workflow)

if __name__ == "__main__":
    unittest.main(verbosity=2)
