"""C1: pure advisory remediation contract; no package manager execution."""
from dataclasses import dataclass
from pathlib import Path
import runpy

LIB = Path(__file__).resolve().parent
D = runpy.run_path(str(LIB / "sysguard-dependencies.py"))
INTERNAL = {"lynis-validator", "debsecan-classifier"}
STATES = {"AVAILABLE", "MISSING", "INVALID", "VERSION_UNKNOWN", "UNVERIFIED", "NOT_APPLICABLE"}


@dataclass(frozen=True)
class Advice:
    component: str
    role: str
    state: str
    action: str
    candidate_packages: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepairPlan:
    platform: tuple
    platform_supported: bool
    advice: tuple[Advice, ...]
    package_checks: tuple[str, ...]
    # Package checks are hints for local metadata verification, not installs.


def catalogue(platform):
    specs = list(D["CORE"] + D["MANAGEMENT"] + D["EXTRAS"])
    for module in D["MODULES"]:
        try:
            specs.extend(D["module_dependencies"](module, platform))
        except ValueError:
            continue
    return {cap.key: cap for cap in specs}


def effective_state(row):
    # A missing or inconsistent runtime observation is never a package
    # installation recommendation. Excluded backends have no runtime probe.
    if row.state not in STATES:
        raise ValueError("unknown capability state")
    if row.state in ("AVAILABLE", "VERSION_UNKNOWN"):
        return row.state if row.runtime == "PRESENT" else "UNVERIFIED"
    if row.state == "NOT_APPLICABLE":
        return row.state if row.runtime == "NOT_CHECKED" else "UNVERIFIED"
    return row.state if row.runtime == row.state else "UNVERIFIED"


def plan(platform, evidence, *, include_extras=False):
    """Return possible next investigative steps, never executable actions.

    Only the trusted catalogue supplies candidate package names. Runtime
    MISSING alone does not establish that a package is uninstalled.
    """
    supported = platform in D["TARGETS"]
    specs = catalogue(platform)
    rows = {}
    for row in evidence:
        if row.key in rows:
            raise ValueError("duplicate capability")
        rows[row.key] = row
        if row.key not in specs and row.key not in INTERNAL and not (
                row.key in D["MODULES"] and row.state in ("NOT_APPLICABLE", "UNVERIFIED")):
            raise ValueError("unknown capability")
        expected_role = specs[row.key].role if row.key in specs else (
                        "internal" if row.key in INTERNAL else "module")
        if row.role != expected_role:
            raise ValueError("capability role mismatch")
        effective_state(row)

    advice = []
    packages = []
    if not supported:
        advice.append(Advice("platform", "platform", "UNVERIFIED", "VERIFY_PLATFORM"))
    expected = list(specs)
    # Internal helpers are not in the existing Doctor inventory; only
    # consume their evidence when explicitly provided by the caller.
    expected.extend(key for key in sorted(INTERNAL) if key in rows)
    # Excluded backends can appear as NOT_APPLICABLE in the inventory;
    # never suggest packages for them, even on unsupported platforms.
    for key in expected:
        cap = specs.get(key)
        role = cap.role if cap else "internal"
        row = rows.get(key)
        state = effective_state(row) if row is not None else "UNVERIFIED"
        if role in ("documentation", "development") and not include_extras:
            continue
        if state == "AVAILABLE":
            continue
        candidates = ()
        if state == "NOT_APPLICABLE":
            # A capability in the applicable catalogue cannot be excluded.
            state = "UNVERIFIED"
        if key in INTERNAL:
            action = "VERIFY_SYSGUARD_PAYLOAD"
        elif key == "tls-ca":
            # A trust-store failure alone is not evidence that CA packages
            # are absent, and no TLS/proxy setting should be changed.
            action = "REVIEW_TLS_TRUST"
        elif state == "VERSION_UNKNOWN":
            action = "VERIFY_METADATA"
        elif state == "UNVERIFIED":
            action = "VERIFY_CAPABILITY"
        elif state == "INVALID":
            action = "INSPECT_RUNTIME"
        elif state == "MISSING" and supported:
            action = "CHECK_PACKAGE"
            candidates = cap.packages
        else:
            action = "VERIFY_CAPABILITY"
        advice.append(Advice(key, role, state, action, candidates))
        packages.extend(candidates)
    return RepairPlan(platform, supported, tuple(advice), tuple(dict.fromkeys(packages)))
