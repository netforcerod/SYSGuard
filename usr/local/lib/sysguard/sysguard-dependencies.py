"""A1: pure dependency catalogue and operational selection policy.

No filesystem probes, package manager calls, installation or scanner execution.
Package names are hints for supported platform profiles, not availability proofs.
"""
from dataclasses import dataclass
import runpy
from pathlib import Path

TARGETS = runpy.run_path(str(Path(__file__).resolve().parent / "sysguard-platform.py"))["TARGETS"]
MODULES = ("aide", "rkhunter", "lynis", "debsecan", "oval")
OFFLINE = ("aide", "rkhunter", "lynis")
HARDENING = ("rkhunter", "lynis")
AIDE_OPS = ("--init", "--update", "--compare", "--promote")
SINGLE = {"--check-aide": "aide", "--rkhunter": "rkhunter", "--rkhunter-propupd": "rkhunter",
          "--lynis": "lynis", **dict.fromkeys(AIDE_OPS, "aide")}


@dataclass(frozen=True)
class Capability:
    key: str
    role: str
    packages: tuple[str, ...]
    probes: tuple[str, ...]


# Probe descriptors are declarative, not executable command lines.
CORE = (
    Capability("bash", "core", ("bash",), ("/bin/bash",)),
    Capability("python", "core", ("python3",), ("/usr/bin/python3", "version>=3.10")),
    Capability("coreutils", "core", ("coreutils",),
               ("date", "cat", "tee", "mktemp", "mkdir", "stat", "rm",
                "chmod", "cp", "chown", "mv", "readlink")),
    Capability("flock", "core", ("util-linux",), ("/usr/bin/flock",)),
)
MANAGEMENT = (
    Capability("dpkg", "management", ("dpkg",), ("/usr/bin/dpkg", "/usr/bin/dpkg-query")),
    Capability("apt", "management", ("apt",), ("/usr/bin/apt", "/usr/bin/apt-cache", "/usr/bin/apt-get")),
)
EXTRAS = (
    Capability("man", "documentation", ("man-db",), ("man",)),
    Capability("jsonschema", "development", ("python3-jsonschema",), ("Draft202012Validator",)),
)
AWK = Capability("awk", "module", ("mawk", "gawk"), ("/usr/bin/awk",))
GREP = Capability("grep", "module", ("grep",), ("grep",))
SED = Capability("sed", "module", ("sed",), ("sed",))
TLS = Capability("tls-ca", "network", ("ca-certificates",), ("TLS trust store",))
APT_PYTHON = Capability("python3-apt", "module", ("python3-apt",), ("import apt",))
SCANNERS = {
    "aide": Capability("aide", "module", ("aide",), ("/usr/bin/aide", "/usr/sbin/aide")),
    "rkhunter": Capability("rkhunter", "module", ("rkhunter",), ("/usr/bin/rkhunter", "/usr/sbin/rkhunter")),
    "lynis": Capability("lynis", "module", ("lynis",), ("/usr/sbin/lynis", "/usr/bin/lynis")),
    "debsecan": Capability("debsecan", "module", ("debsecan",), ("/usr/bin/debsecan",)),
}


def module_dependencies(module, platform):
    """Return candidate requirements or reject unverified backend mappings."""
    backend = TARGETS.get(platform)
    if module == "oval":
        if backend is None:
            raise ValueError("unverified OVAL platform")
        package = "libopenscap8" if platform == ("ubuntu", "22.04", "jammy") else "openscap-scanner"
        return (Capability("oval", "module", (package,), ("/usr/bin/oscap",)), TLS)
    if module == "debsecan":
        if backend != "debsecan":
            raise ValueError("debsecan not applicable")
        return (SCANNERS[module], APT_PYTHON, AWK, TLS)
    if module == "lynis":
        return (SCANNERS[module], AWK)
    if module == "rkhunter":
        return (SCANNERS[module], GREP, AWK)
    if module == "aide":
        return (SCANNERS[module], SED)
    raise ValueError("unknown module")


@dataclass(frozen=True)
class Selection:
    module: str
    policy: str  # required / optional
    applicable: bool


def select(command, platform, *, debsecan_present=None, alternate_profiles=()):
    """Describe v2.4.3 routing. Presence includes broken/non-executable paths.
    No fallback on an invalid scanner or on missing auxiliary requirements.
    """
    alt = frozenset(alternate_profiles)
    if not alt <= set(OFFLINE):
        raise ValueError("unknown alternate profile")
    if command not in ("--check", "--offline", "--check-hardening", "--debsecan", "--oval",
                       "--vulnerabilities", "--vulnerabilities-all") and command not in SINGLE:
        raise ValueError("unknown operational command")
    if command in SINGLE:
        if not alt <= {SINGLE[command]}:
            raise ValueError("profile outside command")
        return (Selection(SINGLE[command], "required", True),)
    if command == "--check-hardening":
        if not alt <= set(HARDENING):
            raise ValueError("profile outside command")
        return tuple(
            Selection(m, "required" if m in alt else "optional", True)
            for m in HARDENING)
    result = []
    if command in ("--check", "--offline"):
        result.extend(Selection(m, "required" if m in alt else "optional", True)
                      for m in OFFLINE)
    elif alt:
        raise ValueError("profile outside command")
    if command == "--offline":
        return tuple(result)
    backend = TARGETS.get(platform)
    policy = "optional" if command == "--check" else "required"
    if command in ("--debsecan", "--oval"):
        module = command[2:]
        result.append(Selection(module, policy, backend is not None and
                                (module != "debsecan" or backend == "debsecan")))
    elif backend is None:
        result.append(Selection("vulnerabilities", policy, False))
    elif command == "--vulnerabilities-all":
        if backend == "debsecan":
            result.append(Selection("debsecan", "required", True))
        result.append(Selection("oval", "required", True))
    else:
        if backend == "debsecan" and type(debsecan_present) is not bool:
            raise ValueError("debsecan presence must be established before selection")
        result.append(Selection("debsecan" if backend == "debsecan" and debsecan_present
                                else "oval", policy, True))
    return tuple(result)


def missing_disposition(policy, state):
    """Decision for the selected module, never a scanner result."""
    if policy not in ("required", "optional"):
        raise ValueError("unknown policy")
    if state == "MISSING":
        return "ERROR" if policy == "required" else "SKIPPED"
    if state == "INVALID":
        return "ERROR"
    if state == "AVAILABLE":
        return "ELIGIBLE"
    if state in ("VERSION_UNKNOWN", "UNVERIFIED"):
        return "REVIEW"
    if state == "NOT_APPLICABLE":
        return "ERROR" if policy == "required" else "SKIPPED"
    raise ValueError("unknown capability state")
