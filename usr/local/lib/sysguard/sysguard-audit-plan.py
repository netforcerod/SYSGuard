"""Global operational configuration preflight (no scanner or writes).
A4d1: build a typed plan; no production dispatch yet.
"""
from dataclasses import dataclass,asdict
import json
import os
from pathlib import Path
import runpy
import sys
import subprocess

HERE=Path(__file__).parent
CFG=runpy.run_path(str(HERE/"sysguard-config.py"))
IO=runpy.run_path(str(HERE/"sysguard-config-preflight.py"))
AIDE=runpy.run_path(str(HERE/"sysguard-aide-cycle.py"))
RKH=runpy.run_path(str(HERE/"sysguard-rkhunter-config.py"))
LYN=runpy.run_path(str(HERE/"sysguard-lynis-config.py"))
CENTRAL=IO["CENTRAL"]
BINS={"aide":("/usr/bin/aide","/usr/sbin/aide"),
      "rkhunter":("/usr/bin/rkhunter","/usr/sbin/rkhunter"),
      "lynis":("/usr/sbin/lynis","/usr/bin/lynis")}
OPERATIONAL={"--check-aide","--check","--offline","--check-hardening","--init","--update","--compare","--promote","--rkhunter","--rkhunter-propupd","--lynis","--debsecan","--vulnerabilities","--vulnerabilities-all","--oval"}
AIDE_COMMAND={"--check-aide":"check","--check":"check","--offline":"check","--init":"init","--update":"update","--compare":"compare","--promote":"promote"}


class PlanError(ValueError):
    pass


@dataclass(frozen=True)
class ModulePlan:
    module: str
    origin: str
    mode: str
    path: str | None
    status: str
    policy: str


@dataclass(frozen=True)
class AuditPlan:
    command: str
    feed_compat: bool
    central: str
    modules: tuple


def binary_available(module):
    primary,alternate=BINS[module]
    path=primary if os.path.lexists(primary) else alternate
    return os.path.isfile(path) and os.access(path,os.X_OK)


def aide_state(path,operation):
    store=AIDE["ProfileStore"](path)
    _,baseline,candidate=store.state()
    if operation=="init" and (baseline is not None or candidate is not None):
        raise PlanError("Init richiede profilo senza database")
    if operation in ("check","update","compare") and baseline is None:
        raise PlanError("Baseline attestata assente")
    if operation=="update" and candidate is not None:
        raise PlanError("Candidato gia presente")
    if operation in ("compare","promote") and candidate is None:
        raise PlanError("Candidato attestato assente")


def plan(args,*,reader=IO["read_checked"],available=binary_available,
         aide_check=aide_state,rkh_check=RKH["profile_files"],
         lynis_check=LYN["verify_profile"]):
    inv=CFG["parse_cli"](args)
    if inv.command not in OPERATIONAL:
        raise CFG["UsageError"]("Preflight operativo: comando non applicabile")
    applicable=CFG["COMMANDS"][inv.command]
    # Vulnerability-only commands never consume scanner config.
    if not applicable:
        return AuditPlan(inv.command,inv.feed_compat,"not_applicable",())
    try:
        text=reader(CENTRAL,contents=True)
        state="available"
    except FileNotFoundError:
        text=None
        state="absent"
    except (OSError,ValueError,IO["TrustError"]) as e:
        raise PlanError("Configurazione centrale non verificabile") from None
    try:
        selected=CFG["resolve"](inv,state,text)
    except CFG["ConfigError"] as e:
        raise PlanError(str(e)) from None
    result=[]
    for s in selected:
        # Legacy/default remain optional in combined audits even if
        # explicitly selected; an actual alternate profile is required.
        policy="required" if inv.command not in ("--check","--offline","--check-hardening") or s.mode=="path" else "optional"
        if s.mode!="path":
            status="LEGACY_DELEGATED" if s.mode=="legacy" else "NATIVE_DELEGATED"
        else:
            if not available(s.module):
                raise PlanError(s.module+": modulo richiesto dal profilo alternativo non disponibile")
            try:
                if s.module=="aide":
                    aide_check(s.path,AIDE_COMMAND[inv.command])
                elif s.module=="rkhunter":
                    rkh_check(s.path)
                elif s.module=="lynis":
                    lynis_check(s.path)
            except Exception:
                # Do not expose configuration data, paths mentioned inside
                # native profiles or underlying exception details.
                raise PlanError(s.module+": preflight profilo alternativo fallito") from None
            status="ALTERNATE_METADATA_STATE_OK"
        result.append(ModulePlan(s.module,s.origin,s.mode,s.path,status,policy))
    return AuditPlan(inv.command,inv.feed_compat,state,tuple(result))


def semantic(plan_value):
    # All selected alternate preflights finish before first audit.
    for module in plan_value.modules:
        if module.mode!="path" or module.module=="lynis":
            continue
        primary,alternate=BINS[module.module]
        binary=primary if os.path.lexists(primary) else alternate
        args=([binary,"--config="+module.path,"--config-check"] if module.module=="aide"
              else [binary,"--config-check","--nolog","--configfile",module.path])
        try:
            rc=subprocess.run(args,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                              timeout=300,check=False).returncode
        except (OSError,subprocess.TimeoutExpired):
            rc=1
        if rc!=0:
            raise PlanError(module.module+": configurazione alternativa rifiutata dal motore")


def transport(p):
    fields=[p.command,"1" if p.feed_compat else "0"]
    by_module={m.module:m for m in p.modules}
    for name in BINS:
        item=by_module.get(name)
        if item is None:
            fields+=["none","none","","optional"]
        else:
            fields += [item.origin,item.mode,item.path if item.mode=="path" else "",item.policy]
    return b"".join(x.encode("utf-8")+b"\0" for x in fields)


def operational_transport(config, dependencies, backend):
    """Fixed-width transport; dependency decisions are not scanner results."""
    modules = {d.module: d for d in dependencies.decisions}
    fields = [backend]
    for name in ("aide", "rkhunter", "lynis", "debsecan", "oval"):
        d = modules.get(name)
        fields.extend((d.status, ", ".join(d.blockers), ", ".join(d.advisories))
                      if d else ("NOT_REQUESTED", "", ""))
    return transport(config) + b"".join(x.encode("utf-8") + b"\0" for x in fields)


def operational(config, classifier, validator, *, dependency=None, read_release=None,
                semantic_check=semantic):
    if dependency is None:
        dependency = runpy.run_path(str(HERE / "sysguard-audit-dependencies.py"))
    platform_helper = dependency["P"]["P"]
    backend = "none"
    platform = ("", "", "")
    if config.command in ("--check", "--debsecan", "--oval", "--vulnerabilities", "--vulnerabilities-all"):
        try:
            data = (read_release or platform_helper["read_release"])()
            platform = (data["ID"], data.get("VERSION_ID", ""), data.get("VERSION_CODENAME", ""))
            backend = dependency["D"]["TARGETS"].get(platform, "none")
        except (ValueError, OSError, UnicodeError):
            # Preserve independent offline modules on a combined audit.
            backend = "error"
    value, _ = dependency["collect"](
        config.command, platform,
        alternate_profiles=tuple(m.module for m in config.modules if m.mode == "path"),
        internal_paths={"debsecan-classifier": classifier, "lynis-validator": validator})
    if value.global_blockers:
        details = list(value.global_blockers)
        for d in value.decisions:
            if d.blockers and d.module in {m.module for m in config.modules if m.mode == "path"}:
                details.extend(d.blockers)
        raise PlanError("Dipendenze preflight globale: " + ", ".join(details))
    semantic_check(config)
    return operational_transport(config, value, backend)


def main(args):
    mode="json"
    if args and args[0] in ("--validate","--transport","--operational-transport"):
        mode=args[0][2:]
        args=args[1:]
    try:
        if mode=="validate":
            inv=CFG["parse_cli"](args)
            if inv.command not in OPERATIONAL:
                raise CFG["UsageError"]("Comando operativo non applicabile")
            return 0
        if os.geteuid()!=0:
            print("[ERROR] Preflight operativo richiede root.",file=sys.stderr)
            return 1
        if mode=="operational-transport":
            if len(args) < 3 or not all(p.startswith("/") for p in args[:2]):
                raise PlanError("Percorsi helper operativi non validi")
            classifier, validator, *args = args
            value=plan(args)
            sys.stdout.buffer.write(operational(value, classifier, validator))
            return 0
        value=plan(args)
        if mode=="transport":
            semantic(value)
            sys.stdout.buffer.write(transport(value))
        else:
            print(json.dumps(asdict(value),ensure_ascii=True,sort_keys=True))
    except CFG["UsageError"] as e:
        print("[ERROR] "+str(e),file=sys.stderr)
        return 2
    except PlanError as e:
        print("[ERROR] "+str(e),file=sys.stderr)
        return 1
    return 0


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
