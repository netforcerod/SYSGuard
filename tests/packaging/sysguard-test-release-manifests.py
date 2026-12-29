#!/usr/bin/python3
"""Read-only checks of release payload and the previous stable baseline."""
import hashlib
from pathlib import Path
import re
import runpy
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[2]
LIB = "usr/local/lib/sysguard/"
CLI = "usr/local/bin/sysguard-v2"
COMPLETION = "usr/local/share/bash-completion/completions/sysguard-v2"
MAN = "usr/local/share/man/"
ADDED = {LIB + name for name in (
    "sysguard-detail-store.py", "sysguard-detail-summary.py",
    "sysguard-report-operator.py")}
V242 = runpy.run_path(str(ROOT / "deploy/deploy-v242.py"))
V243 = runpy.run_path(str(ROOT / "deploy/deploy-v243.py"))
DEV_ADDED = {LIB + name for name in (
    "sysguard-dependencies.py", "sysguard-dependency-probe.py", "sysguard-doctor.py",
    "sysguard-dependency-plan.py", "sysguard-audit-dependencies.py",
    "sysguard-repair-plan.py", "sysguard-package-metadata.py")}


def manifest(name, header):
    lines = (ROOT / name).read_text().splitlines()
    if not lines or lines[0].split("\t") != header:
        raise ValueError(f"{name}: intestazione errata")
    entries = {}
    for line in lines[1:]:
        fields = line.split("\t")
        if len(fields) != len(header):
            raise ValueError(f"{name}: riga errata")
        path, mode = fields[:2]
        if path in entries or not re.fullmatch(r"usr/local/[A-Za-z0-9._/-]+", path):
            raise ValueError(f"{name}: percorso inatteso o duplicato")
        if any(part in ("", ".", "..") for part in path.split("/")):
            raise ValueError(f"{name}: percorso non canonico")
        if mode not in ("0644", "0755"):
            raise ValueError(f"{name}: modo errato")
        entries[path] = mode
    return entries


def hashes(name):
    result = {}
    for line in (ROOT / name).read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (usr/local/[A-Za-z0-9._/-]+)", line)
        if not match or match[2] in result:
            raise ValueError(f"{name}: hash non valido o duplicato")
        result[match[2]] = match[1]
    return result


class ReleaseManifestTests(unittest.TestCase):
    def setUp(self):
        self.runtime = manifest("DEV-DEPLOY-MANIFEST.tsv", ["path", "mode", "role"])
        self.manuals = manifest("MAN-DEPLOY.tsv", ["path", "mode"])
        self.target = hashes("DEV-PAYLOAD.sha256")
        self.target_man = hashes("MAN-PAYLOAD.sha256")

    def test_runtime_inventory(self):
        helpers = {str(p.relative_to(ROOT)) for p in (ROOT / LIB).glob("*.py")
                   if not p.name.startswith("sysguard-test-")}
        self.assertEqual(set(self.runtime), helpers | {CLI, COMPLETION})
        self.assertEqual(len(self.runtime), 36)
        self.assertEqual({p for p, m in self.runtime.items() if m == "0755"},
                         {CLI, LIB + "debsecan-classifier.py"})

    def test_manual_inventory(self):
        pages = {str(p.relative_to(ROOT)) for p in (ROOT / MAN).rglob("*") if p.is_file()}
        self.assertEqual(set(self.manuals), pages)
        self.assertEqual(len(pages), 4)
        self.assertEqual(set(self.manuals.values()), {"0644"})

    def verify_payload(self, entries, checksums):
        self.assertEqual(set(entries), set(checksums))
        for path, digest in checksums.items():
            p = ROOT / path
            self.assertTrue(p.is_file() and not p.is_symlink(), path)
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), digest, path)

    def test_target_runtime(self):
        self.verify_payload(self.runtime, self.target)

    def test_target_manuals(self):
        self.verify_payload(self.manuals, self.target_man)

    def test_base_matches_v243(self):
        base = hashes("BASE-PAYLOAD.sha256")
        base_man = hashes("BASE-MAN-PAYLOAD.sha256")
        self.assertEqual(base | base_man, V243["TARGET_RUNTIME"])
        self.assertEqual(set(base) - set(V242["TARGET_RUNTIME"]), ADDED)
        stable = hashes("PAYLOAD.sha256")
        # Final release: stable and development payload must be identical.
        self.assertEqual(stable, self.target)
        self.assertEqual(manifest("DEPLOY-MANIFEST.tsv", ["path", "mode", "role"]), self.runtime)
        self.assertEqual(set(stable) - set(base), DEV_ADDED)
        self.assertEqual(set(base) - set(stable), set())
        self.assertEqual(set(base_man), set(self.target_man))

    def test_version_consistency(self):
        proc = subprocess.run(["/bin/bash", str(ROOT / CLI), "--version"], capture_output=True, text=True)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "SYSGuard v2.4.7\n", ""))
        for path in self.manuals:
            self.assertIn('"SYSGuard 2.4.7"', (ROOT / path).read_text().splitlines()[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
