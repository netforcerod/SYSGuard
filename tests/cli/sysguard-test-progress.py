#!/usr/bin/python3
"""Offline PTY, logging and signal tests against the actual SYSGuard CLI."""
from pathlib import Path
import re
import runpy
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "progress"
CLI = ROOT / "usr/local/bin/sysguard-v2"

PATTERN = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_]*)\(\) \{\n.*?^\}",
    re.M | re.S,
)

PROGRESS = (
    "progress_start",
    "progress_stop",
    "progress_cleanup",
)

GENERATED = {
    "progress.sh": PROGRESS,
    "run-logged-functions.sh": PROGRESS + (
        "run_logged",
        "logging_fatal",
    ),
    "signal-functions.sh": PROGRESS + (
        "timestamp",
        "logging_fatal",
        "run_logged",
        "release_lock",
        "cleanup",
    ),
}

GROUPS = (
    ("test-progress.py", "ProgressTests", 14),
    ("test-run-logged.py", "PipelineTests", 8),
    ("test-signals.py", "SignalTests", 5),
)


def generate_functions(destination):
    source = CLI.read_text()
    functions = {}

    for match in PATTERN.finditer(source):
        name = match.group(1)
        if name in functions:
            raise RuntimeError(f"Duplicate CLI function: {name}")
        functions[name] = match.group()

    globals_found = re.findall(
        r'^SG_PROGRESS_PID=""$', source, re.M
    )
    if len(globals_found) != 1:
        raise RuntimeError("Progress initial state not recognized")

    for filename, names in GENERATED.items():
        missing = set(names) - functions.keys()
        if missing:
            raise RuntimeError(f"Missing CLI functions: {missing}")

        content = (
            globals_found[0] + "\n\n"
            + "\n\n".join(functions[name] for name in names)
            + "\n"
        )
        (destination / filename).write_text(content)


def main():
    # Keep executable fixtures on the source filesystem.
    # NetForce mounts /tmp with noexec.
    with tempfile.TemporaryDirectory(
        prefix=".progress-test-",
        dir=FIXTURES.parent,
    ) as directory:
        work = Path(directory)

        for fixture in FIXTURES.iterdir():
            if fixture.suffix in (".py", ".sh"):
                shutil.copy2(fixture, work / fixture.name)

        generate_functions(work)
        suite = unittest.TestSuite()
        loader = unittest.TestLoader()

        for index, (filename, classname, expected) in enumerate(GROUPS):
            namespace = runpy.run_path(
                str(work / filename),
                run_name=f"sysguard_progress_{index}",
            )
            group = loader.loadTestsFromTestCase(namespace[classname])

            if group.countTestCases() != expected:
                raise RuntimeError(f"Unexpected test count: {filename}")

            suite.addTests(group)

        if suite.countTestCases() != 27:
            raise RuntimeError("Unexpected progress suite size")

        result = unittest.TextTestRunner(verbosity=2).run(suite)

        return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
