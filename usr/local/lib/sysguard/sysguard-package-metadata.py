"""C2: read-only local package metadata for the advisory repair plan."""
import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE / "sysguard-repair-plan.py"))
P = runpy.run_path(str(HERE / "sysguard-platform.py"))
VERSION = re.compile(r"[0-9][A-Za-z0-9.+:~\-]*", re.ASCII)
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


@dataclass(frozen=True)
class Installed:
    state: str
    version: str | None = None


@dataclass(frozen=True)
class Candidate:
    state: str
    version: str | None = None
    installed_version: str | None = None


@dataclass(frozen=True)
class Metadata:
    package: str
    installed: Installed
    candidate: Candidate
    action: str


def execute(args):
    # Fixed paths, no inherited APT_CONFIG/DPKG_ROOT, network or shell.
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, encoding="utf-8", errors="strict",
                              check=False, timeout=15, env=ENV, cwd="/")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def allowed(platform):
    if platform not in R["D"]["TARGETS"]:
        return frozenset()
    return frozenset(p for cap in R["catalogue"](platform).values() for p in cap.packages)


def validate_names(platform, names):
    names=tuple(dict.fromkeys(names))
    if not set(names) <= allowed(platform):
        raise ValueError("package outside supported catalogue")
    return names


def installed(package, response):
    unknown=Installed("UNVERIFIED")
    if response is None:
        return unknown
    if (response.returncode == 1 and not response.stdout.strip() and
            response.stderr.strip() == f"dpkg-query: no packages found matching {package}"):
        return Installed("NOT_INSTALLED")
    if response.returncode != 0 or response.stderr.strip():
        return unknown
    lines=response.stdout.splitlines()
    if len(lines)!=1:
        return unknown
    fields=lines[0].split("\t")
    if len(fields)!=3:
        return unknown
    status,name,version=fields
    if not re.fullmatch(re.escape(package)+r"(?::[a-z0-9-]+)?",name,re.ASCII):
        return unknown
    if not re.fullmatch(r"[uihrp][ncHUFWti][ R]",status):
        return unknown
    if version and not VERSION.fullmatch(version):
        return unknown
    if status[2]=="R":
        return Installed("PARTIAL",version or None)
    if status[1]=="i":
        return Installed("INSTALLED",version) if version else unknown
    if status[1]=="n":
        return Installed("NOT_INSTALLED")
    if status[1]=="c":
        return Installed("RESIDUAL_CONFIG",version or None)
    return Installed("PARTIAL",version or None)


def candidates(names, response):
    unknown={name:Candidate("UNVERIFIED") for name in names}
    if response is None or response.returncode!=0 or response.stderr.strip():
        return unknown
    rows={}
    current=None
    for line in response.stdout.splitlines():
        if line and not line[0].isspace():
            header=line.rstrip()
            if not header.endswith(":") or header[:-1] not in names or header[:-1] in rows:
                return unknown
            current=header[:-1]
            rows[current]={}
            continue
        if not line.strip():
            continue
        if current is None:
            return unknown
        # Ignore version table details; only accept the two exact fields.
        for key in ("Installed","Candidate"):
            prefix="  "+key+": "
            if line.startswith(prefix):
                value=line[len(prefix):].strip()
                if key in rows[current] or (value!="(none)" and not VERSION.fullmatch(value)):
                    return unknown
                rows[current][key]=None if value=="(none)" else value
    result={}
    for name in names:
        if name not in rows:
            result[name]=Candidate("NOT_LISTED")
        elif set(rows[name])!={"Installed","Candidate"}:
            result[name]=Candidate("UNVERIFIED")
        else:
            row=rows[name]
            result[name]=Candidate("AVAILABLE" if row["Candidate"] else "NO_CANDIDATE",
                                   row["Candidate"],row["Installed"])
    return result


def advice(i,c):
    if i.state=="PARTIAL":
        return "REVIEW_PACKAGE_STATE"
    if i.state=="UNVERIFIED":
        return "VERIFY_METADATA"
    if c.state in ("AVAILABLE","NO_CANDIDATE"):
        expected=i.version if i.state=="INSTALLED" else None
        if c.installed_version!=expected:
            return "VERIFY_METADATA"
    if i.state=="INSTALLED":
        return "INSPECT_INSTALLED_PACKAGE"
    if i.state in ("NOT_INSTALLED","RESIDUAL_CONFIG"):
        if c.state=="AVAILABLE":
            return "REVIEW_LOCAL_CANDIDATE"
        if c.state in ("NO_CANDIDATE","NOT_LISTED"):
            return "NO_CONFIRMED_LOCAL_CANDIDATE"
    return "VERIFY_METADATA"


def collect(platform, names, run=execute):
    names=validate_names(platform,names)
    if not names:
        return ()
    # Batch apt-cache once. Disable on-disk APT caches; policy uses local metadata.
    cached=candidates(names,run(["/usr/bin/apt-cache","-o","Dir::Cache::pkgcache=",
                                  "-o","Dir::Cache::srcpkgcache=","policy",*names]))
    result=[]
    for name in names:
        i=installed(name,run(["/usr/bin/dpkg-query","-W",
                             "-f=${db:Status-Abbrev}\\t${binary:Package}\\t${Version}\\n","--",name]))
        c=cached[name]
        result.append(Metadata(name,i,c,advice(i,c)))
    return tuple(result)


def enrich(plan, *, run=execute):
    if not plan.platform_supported:
        return ()
    return collect(plan.platform,plan.package_checks,run)


def main(args=None):
    parser=argparse.ArgumentParser(description="Diagnostica metadati locali APT/dpkg, sola lettura")
    parser.add_argument("--inspect",action="append",required=True,
                        help="Pacchetto del catalogo della piattaforma; ripetibile")
    opts=parser.parse_args(args)
    try:
        data=P["read_release"]()
        platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
        result=collect(platform,opts.inspect)
    except (ValueError,OSError,UnicodeError):
        print("[ERROR] Piattaforma o pacchetto fuori catalogo, oppure metadati non leggibili.",file=sys.stderr)
        return 2
    rows=[asdict(row) for row in result]
    for row in rows:
        row["action_if_capability_missing"]=row.pop("action")
    print(json.dumps({"platform":platform,"metadata":rows},
                     ensure_ascii=True,indent=2))
    # Collection status only; not a Doctor or audit verdict.
    return 0


if __name__=="__main__":
    sys.exit(main())
