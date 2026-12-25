"""Read-only dependency Doctor; configuration preflight is orchestrated by CLI."""
import os
from pathlib import Path
import runpy
import sys

HERE=Path(__file__).resolve().parent
LIB=HERE
PROBE=runpy.run_path(str(HERE/"sysguard-dependency-probe.py"))
D=PROBE["D"]
P=PROBE["P"]
RENDER=runpy.run_path(str(LIB/"sysguard-console.py"))["renderer"]
GROUPS=(
    ("core","REQUISITI ESSENZIALI"),
    ("management","GESTIONE PIATTAFORMA"),
    ("module","MODULI E DIPENDENZE"),
    ("network","REQUISITI RETE"),
    ("documentation","DOCUMENTAZIONE (INFORMATIVA)"),
    ("development","SVILUPPO (INFORMATIVO)"),
)
INFORMATIONAL={"documentation","development"}
VALID_STATES={"AVAILABLE","MISSING","INVALID","VERSION_UNKNOWN","UNVERIFIED","NOT_APPLICABLE"}


def row_status(row):
    if row.state not in VALID_STATES:
        return 1
    if row.role in INFORMATIONAL or row.state=="NOT_APPLICABLE":
        return 0
    if row.role=="core" and row.state in ("INVALID","MISSING","UNVERIFIED"):
        return 1
    return 0 if row.state=="AVAILABLE" else 10


def combine(*codes):
    if 2 in codes:
        return 2
    if any(code not in (0,10) for code in codes):
        return 1
    return 10 if 10 in codes else 0


def dependency_status(profile,rows):
    if profile not in ("TARGET","UNVERIFIED","UNSUPPORTED"):
        return 1
    # Core evidence must be complete, not inferred from an empty inventory.
    keys=[row.key for row in rows]
    if len(set(keys))!=len(keys) or not {cap.key for cap in D["CORE"]}<=set(keys):
        return 1
    if any(row.role not in dict(GROUPS) for row in rows):
        return 1
    core={cap.key for cap in D["CORE"]}
    if any((row.key in core) != (row.role=="core") or
           (row.role=="core" and row.state=="NOT_APPLICABLE") for row in rows):
        return 1
    expected={cap.key for cap in D["CORE"]+D["MANAGEMENT"]+D["EXTRAS"]}
    expected.update(D["MODULES"])
    expected.update(("sed","grep","awk"))
    by_key={row.key:row for row in rows}
    if not expected<=set(keys):
        return 1
    if profile=="TARGET":
        if "tls-ca" not in by_key:
            return 1
        if by_key["debsecan"].state!="NOT_APPLICABLE" and "python3-apt" not in by_key:
            return 1
    return combine({"TARGET":0,"UNVERIFIED":10,"UNSUPPORTED":1}[profile],
                   *(row_status(row) for row in rows))


def module_coverage(platform,rows):
    by_key={row.key:row for row in rows}
    result=[]
    for module in D["MODULES"]:
        try:
            caps=D["module_dependencies"](module,platform)
        except ValueError:
            row=by_key.get(module)
            state=row.state if row and row.state=="NOT_APPLICABLE" else "UNVERIFIED"
            result.append((module,state,()))
            continue
        issues=[]
        for cap in caps:
            row=by_key.get(cap.key)
            if row is None:
                issues.append((cap.key,"UNVERIFIED"))
            elif row.state!="AVAILABLE":
                issues.append((cap.key,row.state))
        result.append((module,"REVIEW" if issues else "ELIGIBLE",tuple(issues)))
    return tuple(result)


def safe(text):
    # Do not let external metadata inject control characters in the console.
    return "".join(c if c.isprintable() else "?" for c in str(text))


def render_inventory(data,rows,emit):
    platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
    profile,backend=P["profile"](data)
    emit("title","SYSGuard v2.4.5 - Doctor")
    emit("plain","Sistema: "+safe(data.get("PRETTY_NAME") or data["ID"]))
    emit("plain","Profilo: "+profile)
    emit("plain","Backend previsto: "+(backend or "-"))
    for role,heading in GROUPS:
        emit("title","\n=== "+heading+" ===")
        for row in rows:
            if row.role!=role:
                continue
            rc=row_status(row)
            kind="ok" if row.state=="AVAILABLE" else "plain" if row.state=="NOT_APPLICABLE" else "error" if rc==1 else "reserve"
            packages=", ".join(safe(n)+"="+safe(v) for n,v in row.packages) or "-"
            emit(kind,f"{row.key:<18} {row.state:<18} {packages}")
            if row.state not in ("AVAILABLE","NOT_APPLICABLE"):
                emit("plain","  "+safe(row.reason))
    emit("title","\n=== COPERTURA POTENZIALE MODULI ===")
    for module,state,issues in module_coverage(platform,rows):
        emit("ok" if state=="ELIGIBLE" else "plain" if state=="NOT_APPLICABLE" else "reserve",
             f"{module:<18} {state:<18}")
        for key,status in issues:
            emit("plain",f"  {key}: {status}")
    emit("plain","\nAVAILABLE = evidenza di disponibilita e metadati; non prova di integrita.")
    emit("plain","ELIGIBLE = requisiti catalogati rilevati; non esito di scansione.")
    emit("plain","Documentazione e sviluppo non incidono sul codice operativo Doctor.")
    emit("plain","Nessun audit, feed, installazione o modifica di configurazione.")
    rc=dependency_status(profile,rows)
    emit({0:"ok",10:"reserve",1:"error"}[rc],f"Esito diagnostica dipendenze: {rc}")
    return rc


PLAN_ACTIONS={
    "CHECK_PACKAGE":"Verificare lo stato locale dei pacchetti candidati.",
    "VERIFY_PLATFORM":"Verificare identificazione e supporto della piattaforma.",
    "VERIFY_CAPABILITY":"Raccogliere evidenze ulteriori sulla disponibilita.",
    "VERIFY_METADATA":"Verificare metadati e versione del pacchetto.",
    "INSPECT_RUNTIME":"Verificare il binario o modulo non utilizzabile.",
    "REVIEW_TLS_TRUST":"Verificare la catena di fiducia TLS; nessun bypass.",
    "VERIFY_SYSGUARD_PAYLOAD":"Verificare integrita e accesso al file SYSGuard con privilegi adeguati; non modificare i permessi automaticamente.",
}
PACKAGE_ACTIONS={
    "REVIEW_PACKAGE_STATE":"Verificare lo stato incompleto del pacchetto.",
    "VERIFY_METADATA":"Verificare metadati locali non conclusivi o incoerenti.",
    "INSPECT_INSTALLED_PACKAGE":"Pacchetto registrato: verificare i file e la capability.",
    "REVIEW_LOCAL_CANDIDATE":"Valutare il candidato locale e le dipendenze prima di decidere.",
    "NO_CONFIRMED_LOCAL_CANDIDATE":"Nessun candidato locale confermato; verificare le sorgenti APT.",
}


def render_plan(platform, rows, emit, *, planner=None, enrich=None, inspect_internal=None):
    """Advisory only; use the existing inventory, never run another scanner."""
    emit("title","\n=== PIANO DI RISOLUZIONE (CONSULTIVO) ===")
    try:
        if planner is None:
            planner=runpy.run_path(str(LIB/"sysguard-repair-plan.py"))["plan"]
        if enrich is None:
            enrich=runpy.run_path(str(LIB/"sysguard-package-metadata.py"))["enrich"]
        if inspect_internal is None:
            inspect_internal=runpy.run_path(str(LIB/"sysguard-audit-dependencies.py"))["internal_evidence"]
        by_key={row.key:row for row in rows}
        internal=[]
        # These are the paths used by the operational CLI; private helpers
        # can remain unverified when Doctor runs without root.
        for module,key,filename in (
            ("lynis","lynis-validator","lynis-validator.awk"),
            ("debsecan","debsecan-classifier","debsecan-classifier.py"),
        ):
            row=by_key.get(module)
            if row is not None and row.runtime=="PRESENT":
                internal.append(inspect_internal(key,Path("/usr/local/lib/sysguard")/filename))
        result=planner(platform,tuple(rows)+tuple(internal))
        metadata={r.package:r for r in enrich(result)} if result.package_checks else {}
        if set(metadata)!=set(result.package_checks):
            raise ValueError("incomplete package metadata")
        if not result.advice:
            emit("ok","Nessuna azione proposta per le capability operative osservate.")
        for item in result.advice:
            emit("reserve",f"{safe(item.component):<22} {safe(item.state):<16} {safe(item.action)}")
            emit("plain","  "+PLAN_ACTIONS[item.action])
            if len(item.candidate_packages)>1:
                emit("plain","  Pacchetti alternativi: valutare uno appropriato, non tutti automaticamente.")
            for package in item.candidate_packages:
                row=metadata[package]
                installed=row.installed.state+(" "+safe(row.installed.version) if row.installed.version else "")
                candidate=row.candidate.state+(" "+safe(row.candidate.version) if row.candidate.version else "")
                emit("plain",f"  {safe(package)}: dpkg={installed} | APT locale={candidate}")
                emit("plain",f"    {row.action}: {PACKAGE_ACTIONS[row.action]}")
        emit("plain","Metadati APT locali: freschezza, installabilita e risoluzione dipendenze non verificate.")
        emit("plain","Il piano e consultivo e non modifica il normale esito diagnostico.")
        emit("plain","Nessuna installazione, riparazione, aggiornamento APT o modifica automatica.")
        return 0
    except (ValueError, KeyError, OSError, UnicodeError, ImportError) as exc:
        emit("error","[ERROR] Piano consultivo non completato: "+safe(exc),file=sys.stderr)
        return 1


def split_plan(args):
    if args.count("--plan")>1:
        raise ValueError("Usare una sola opzione --plan.")
    return [arg for arg in args if arg!="--plan"],"--plan" in args


def diagnose(data,emit,with_plan=False):
    platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
    rows=PROBE["inventory"](platform)
    rc=render_inventory(data,rows,emit)
    if with_plan:
        rc=combine(rc,render_plan(platform,rows,emit))
    return rc


def parse_color(args,env=None,stdout=None,stderr=None):
    if env is None: env=os.environ
    if stdout is None: stdout=sys.stdout
    if stderr is None: stderr=sys.stderr
    mode="auto"
    seen=False
    config=[]
    for arg in args:
        if arg=="--color" or arg.startswith("--color="):
            if seen or arg not in ("--color=auto","--color=always","--color=never"):
                raise ValueError("Usare una sola opzione --color=auto|always|never.")
            seen=True; mode=arg.split("=",1)[1]
        else:
            config.append(arg)
    auto=not env.get("NO_COLOR") and env.get("TERM","dumb")!="dumb"
    colors=lambda stream: mode=="always" or (mode=="auto" and auto and stream.isatty())
    orange="38;5;208" if ("256color" in env.get("TERM","") or
                          env.get("TERM","").endswith("-direct") or
                          env.get("COLORTERM") in ("truecolor","24bit")) else "93"
    return config,RENDER(colors(stdout),colors(stderr),orange)


def main(args):
    try:
        config,emit=parse_color(args)
        config,with_plan=split_plan(config)
    except ValueError as exc:
        print("[ERROR] "+str(exc),file=sys.stderr)
        return 2
    preflight=runpy.run_path(str(LIB/"sysguard-config-preflight.py"),
                            init_globals={"SYSGUARD_RENDER":emit})["preflight"]
    config_rc=preflight(config)
    if config_rc==2:
        return 2
    try:
        data=P["read_release"]()
    except (ValueError,OSError,UnicodeError):
        emit("error","[ERROR] Identificazione piattaforma non disponibile.",file=sys.stderr)
        return 1
    platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
    rc=combine(config_rc,diagnose(data,emit,with_plan))
    emit({0:"ok",10:"reserve",1:"error"}[rc],f"Esito Doctor (laboratorio): {rc}")
    return rc


def dependency_main(args):
    if args not in (["--doctor"],["--doctor","--plan"]):
        print("[ERROR] Invocazione diagnostica dipendenze non valida.",file=sys.stderr)
        return 2
    emit=globals().get("SYSGUARD_RENDER") or RENDER(False,False,"93")
    try:
        data=P["read_release"]()
    except (ValueError,OSError,UnicodeError):
        emit("error","[ERROR] Identificazione piattaforma non disponibile.",file=sys.stderr)
        return 1
    platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
    return diagnose(data,emit,args==["--doctor","--plan"])


if __name__=="__main__":
    sys.exit(dependency_main(sys.argv[1:]))
