"""B2a: collect just the evidence applicable to a proposed audit.

Read-only; no scanner, audit lock, configuration parsing or package queries.
The CLI integration must supply the already-resolved alternate profile names
and its actual internal helper paths.
"""
import argparse
from dataclasses import asdict
import errno
import json
import os
from pathlib import Path
import runpy
import stat
import sys

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "sysguard-dependency-probe.py"))
M = runpy.run_path(str(HERE / "sysguard-dependency-plan.py"))
D = P["D"]
INTERNAL = {
    "debsecan-classifier": ("/usr/local/lib/sysguard/debsecan-classifier.py", os.X_OK),
    "lynis-validator": ("/usr/local/lib/sysguard/lynis-validator.awk", os.R_OK),
}


def readable_state(path):
    """Match the regular/readable file contract of the Lynis validator."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "MISSING"
    except OSError:
        return "UNVERIFIED"
    try:
        mode = os.stat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "INVALID"
    except OSError as exc:
        return "INVALID" if exc.errno == errno.ELOOP else "UNVERIFIED"
    if not stat.S_ISREG(mode):
        return "INVALID"
    # Access is relative to the caller. A real, regular file may be
    # intentionally private (e.g. root:root 0600). Failure to establish
    # readability is not evidence that the file itself is invalid.
    return "PRESENT" if os.access(path, os.R_OK) else "UNVERIFIED"


def internal_evidence(key, path, *, executable=P["path_state"], readable=readable_state):
    access = INTERNAL[key][1]
    runtime = executable(path) if access == os.X_OK else readable(path)
    return P["Evidence"](key, "internal", "AVAILABLE" if runtime == "PRESENT" else runtime,
                         runtime, "NOT_CHECKED", (str(path),), reason="local helper access only")


def inspect_runtime(cap):
    return P["inspect"](cap, metadata=False)


def collect(command, platform, *, alternate_profiles=(), internal_paths=None,
            inspector=inspect_runtime, inspect_internal=internal_evidence):
    """Deduplicate shared dependencies and never query out-of-scope packages."""
    rows = {}
    paths = {key: value[0] for key, value in INTERNAL.items()}
    if internal_paths is not None:
        if set(internal_paths) != set(INTERNAL):
            raise ValueError("invalid internal helper inventory")
        paths.update(internal_paths)
    alt = tuple(alternate_profiles)

    def add(cap):
        if cap.key not in rows:
            rows[cap.key] = inspector(cap)

    # Validate selection arguments before collecting evidence.
    D["select"](command, platform, debsecan_present=True, alternate_profiles=alt)
    for cap in D["CORE"]:
        add(cap)
    # Auto on Debian alone needs positive absence evidence to choose OVAL.
    if command in ("--check", "--vulnerabilities") and D["TARGETS"].get(platform) == "debsecan":
        add(D["SCANNERS"]["debsecan"])
    selected = D["select"](command, platform,
                           debsecan_present=M["evidence_state"](rows, "debsecan") != "MISSING",
                           alternate_profiles=alt)
    for selection in selected:
        module = selection.module
        if not selection.applicable:
            continue
        specs = {c.key: c for c in D["module_dependencies"](module, platform)}
        add(specs[module])
        if M["evidence_state"](rows, module) == "MISSING":
            continue
        for key in M["requirements"](module, command, platform, module in alt):
            if key in rows:
                continue
            if key in paths:
                rows[key] = inspect_internal(key, paths[key])
            else:
                add(specs[key])
    result = M["plan"](command, platform, tuple(rows.values()), alternate_profiles=alt)
    return result, tuple(rows.values())


def main(args=None):
    parser = argparse.ArgumentParser(description="Diagnostica preflight dipendenze (sola lettura)")
    parser.add_argument("command", choices=sorted(D["SINGLE"].keys() |
                        {"--check", "--offline", "--check-hardening", "--debsecan", "--oval",
                         "--vulnerabilities", "--vulnerabilities-all"}))
    parser.add_argument("--alternate-profile", action="append", choices=D["OFFLINE"], default=[])
    # JSON only; for now the laboratory interface uses installed helper paths.
    # A caller can use the Python function to supply known staging paths.
    opts = parser.parse_args(args)
    try:
        if opts.command in ("--offline", "--check-hardening") or opts.command in D["SINGLE"]:
            platform = ("", "", "")
        else:
            data = P["P"]["read_release"]()
            platform = (data["ID"], data.get("VERSION_ID", ""), data.get("VERSION_CODENAME", ""))
        result, rows = collect(opts.command, platform, alternate_profiles=opts.alternate_profile)
    except (ValueError, OSError, UnicodeError):
        print("[ERROR] Raccolta preflight dipendenze fallita.", file=sys.stderr)
        return 1
    print(json.dumps({"platform": platform, "plan": asdict(result),
                      "evidence": [asdict(r) for r in rows]}, ensure_ascii=True, indent=2))
    return result.dependency_rc


if __name__ == "__main__":
    sys.exit(main())
