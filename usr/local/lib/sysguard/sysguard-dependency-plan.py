"""B1: pure audit dependency decisions. No probes or scanner execution."""
from dataclasses import dataclass, replace
from pathlib import Path
import runpy

D = runpy.run_path(str(Path(__file__).resolve().parent /
                       "sysguard-dependencies.py"))


@dataclass(frozen=True)
class Decision:
    module: str
    policy: str
    status: str
    blockers: tuple[str, ...] = ()
    advisories: tuple[str, ...] = ()


@dataclass(frozen=True)
class Plan:
    command: str
    decisions: tuple[Decision, ...]
    global_blockers: tuple[str, ...]
    advisories: tuple[str, ...]
    correlation: str
    dependency_rc: int


def evidence_state(rows, key):
    row = rows.get(key)
    if row is None:
        return "UNVERIFIED"
    if (row.state in ("AVAILABLE", "VERSION_UNKNOWN") and
            row.runtime == "PRESENT"):
        return row.state
    if row.state == row.runtime and row.state in ("MISSING", "INVALID", "UNVERIFIED"):
        return row.state
    return "UNVERIFIED"


def requirements(module, command, platform, alternate):
    keys = [c.key for c in D["module_dependencies"](module, platform)]
    if module == "aide" and (command != "--compare" or alternate):
        keys.remove("sed")
    if module == "rkhunter" and command == "--rkhunter-propupd":
        keys = [module]
    if module == "debsecan":
        keys.append("debsecan-classifier")
    if module == "lynis":
        keys.append("lynis-validator")
    return tuple(keys)


def plan(command, platform, evidence, *, alternate_profiles=()):
    rows = {}
    for row in evidence:
        if row.key in rows:
            raise ValueError("duplicate capability: " + row.key)
        rows[row.key] = row
    alt = frozenset(alternate_profiles)
    # Unknown or invalid presence must not silently switch Debian backend.
    selection = D["select"](command, platform,
                            debsecan_present=evidence_state(rows, "debsecan") != "MISSING",
                            alternate_profiles=alt)
    blockers, advisories, decisions = [], [], []

    def assess(key, issues, notes, *, advisory_only=False):
        state = evidence_state(rows, key)
        if state == "AVAILABLE":
            return
        label = f"{key}:{state}"
        if state == "VERSION_UNKNOWN" or advisory_only:
            notes.append(label)
        else:
            issues.append(label)

    for cap in D["CORE"]:
        assess(cap.key, blockers, advisories)
    for selected in selection:
        module, policy = selected.module, selected.policy
        issues, notes = [], []
        if not selected.applicable:
            status = "ERROR" if policy == "required" else "SKIPPED"
            issues.append(f"{module}:NOT_APPLICABLE")
        elif evidence_state(rows, module) == "MISSING":
            status = "ERROR" if policy == "required" else "SKIPPED"
            issues.append(f"{module}:MISSING")
        else:
            for key in requirements(module, command, platform, module in alt):
                # Default CA probe is not proof of actual engine trust context.
                assess(key, issues, notes, advisory_only=key == "tls-ca")
            status = "ERROR" if issues else "ELIGIBLE"
        if module in alt and status != "ELIGIBLE":
            blockers.append(f"{module}:ALTERNATE_PROFILE_DEPENDENCIES")
        decisions.append(Decision(module, policy, status, tuple(issues), tuple(notes)))

    if blockers:
        decisions = [replace(d, status="NOT_RUN") if d.status == "ELIGIBLE" else d
                     for d in decisions]
    if command == "--vulnerabilities-all" and D["TARGETS"].get(platform) == "debsecan":
        eligible = {d.module for d in decisions if d.status == "ELIGIBLE"}
        correlation = "ELIGIBLE_IF_RESULTS" if {"debsecan", "oval"} <= eligible else "NOT_RUN"
    else:
        correlation = "NOT_REQUESTED"
    rc = (1 if blockers or any(d.status == "ERROR" for d in decisions) else
          10 if any(d.status == "SKIPPED" for d in decisions) else 0)
    return Plan(command, tuple(decisions), tuple(blockers), tuple(advisories), correlation, rc)
