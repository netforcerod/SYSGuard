#!/usr/bin/python3
"""D2: verified rootless projection of the manual SYSGuard payload to Debian paths.

No live installation, mutation of sources, external process or package manager.
"""
import argparse
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
LIB = "usr/local/lib/sysguard/"
CLI = "usr/local/bin/sysguard-v2"
COMPLETION = "usr/local/share/bash-completion/completions/sysguard-v2"
MAN = "usr/local/share/man/"
VALIDATOR_SHA = "6ca5e147bc0ac45ed751d25781d7d8bb3cc8e88ba21bfdc14765b5acf143c99d"

# Source->package mapping. Change only at build time, never from an environment
# variable, operator config, runtime probing, or fallback to an old installation.
PREFIXES = {
    "/usr/local/bin/": "/usr/bin/",
    "/usr/local/lib/sysguard/": "/usr/lib/sysguard/",
    "/usr/local/lib/sysguard": "/usr/lib/sysguard",
    "/usr/local/etc/sysguard/": "/etc/sysguard/",
    "/usr/local/share/man/": "/usr/share/man/",
    "/usr/local/share/bash-completion/": "/usr/share/bash-completion/",
}
AIDE = "/usr/local/etc/sysguard/aide-sysguard-v2.conf"
CENTRAL = "/usr/local/etc/sysguard/sysguard.conf"
WHITELIST = "/usr/local/etc/sysguard/debsecan.whitelist"
CLASSIFIER = "/usr/local/lib/sysguard/debsecan-classifier.py"
VALIDATOR = "/usr/local/lib/sysguard/lynis-validator.awk"
# Exact expected occurrences per file. A new reference fails the projection
# until reviewed, even if it is in a comment or a manual.
REFERENCES = {
    CLI: {AIDE: 1, CLASSIFIER: 1, VALIDATOR: 1},
    LIB+"debsecan-classifier.py": {WHITELIST: 1},
    LIB+"sysguard-config.py": {AIDE: 1},
    LIB+"sysguard-config-preflight.py": {CENTRAL: 1},
    LIB+"sysguard-aide-contract.py": {AIDE: 1},
    LIB+"sysguard-audit-dependencies.py": {CLASSIFIER: 1, VALIDATOR: 1},
    LIB+"sysguard-doctor.py": {"/usr/local/lib/sysguard": 1},
    COMPLETION: {"/usr/local/bin/sysguard-v2": 1},
    MAN+"man1/sysguard-v2.1": {CENTRAL: 1},
    MAN+"man5/sysguard.conf.5": {CENTRAL: 1, AIDE: 1},
    MAN+"man7/sysguard-aide.7": {AIDE: 1, "/usr/local/etc/sysguard/esempio.conf": 4},
}
PATH_RE = re.compile(r"[A-Za-z0-9._/-]+", re.ASCII)


class LayoutError(ValueError):
    pass


@dataclass(frozen=True)
class Entry:
    source: str
    destination: str
    mode: int
    data: bytes


def digest(data):
    return hashlib.sha256(data).hexdigest()


def checked_relative(name):
    if not PATH_RE.fullmatch(name) or any(p in ("", ".", "..") for p in name.split("/")):
        raise LayoutError("unsafe relative path")
    return name


def mapped(path):
    if not path.startswith("/usr/local/"):
        raise LayoutError("not a manual installation path")
    for old,new in PREFIXES.items():
        if old.endswith("/") and path.startswith(old):
            return new+path[len(old):]
        if not old.endswith("/") and path==old:
            return new
    raise LayoutError("unmapped manual installation path")


def destination(path):
    checked_relative(path)
    if path == "lynis-validator.awk":
        return "usr/lib/sysguard/lynis-validator.awk"
    return checked_relative(mapped("/"+path).lstrip("/"))


def read_regular(root, name):
    checked_relative(name)
    current=root
    for part in PurePosixPath(name).parts:
        current=current/part
        if current.is_symlink():
            raise LayoutError("symbolic link in source path")
    if not current.is_file():
        raise LayoutError("missing or nonregular source: "+name)
    return current.read_bytes()


def manifest(root, filename, header):
    lines=read_regular(root,filename).decode("utf-8").splitlines()
    if not lines or lines[0].split("\t")!=header:
        raise LayoutError("invalid manifest header")
    entries={}
    for line in lines[1:]:
        fields=line.split("\t")
        if len(fields)!=len(header):
            raise LayoutError("invalid manifest row")
        name,mode=fields[:2]
        checked_relative(name)
        if name in entries or mode not in ("0644","0755"):
            raise LayoutError("duplicate path or unexpected mode")
        entries[name]=int(mode,8)
    return entries


def hashes(root, filename):
    entries={}
    for line in read_regular(root,filename).decode("utf-8").splitlines():
        match=re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9._/-]+)",line)
        if not match or match[2] in entries:
            raise LayoutError("invalid checksum manifest")
        entries[checked_relative(match[2])]=match[1]
    return entries


def transform(path,data):
    refs=REFERENCES.get(path,{})
    text=data.decode("utf-8")
    for old,count in refs.items():
        if text.count(old)!=count:
            raise LayoutError("unexpected reference count: "+path+" "+old)
        text=text.replace(old,mapped(old))
    if "/usr/local" in text:
        raise LayoutError("unreviewed manual installation reference: "+path)
    return text.encode("utf-8")


def collect(root=ROOT):
    root=Path(root)
    runtime=manifest(root,"DEV-DEPLOY-MANIFEST.tsv",["path","mode","role"])
    manuals=manifest(root,"MAN-DEPLOY.tsv",["path","mode"])
    expected=hashes(root,"DEV-PAYLOAD.sha256")
    man_hashes=hashes(root,"MAN-PAYLOAD.sha256")
    if (set(runtime)!=set(expected) or set(manuals)!=set(man_hashes)
            or set(runtime)&set(manuals)):
        raise LayoutError("manifest/checksum mismatch")
    if not {CLI,COMPLETION}<=set(runtime) or not set(REFERENCES)<=set(runtime)|set(manuals):
        raise LayoutError("required source absent")
    if (any(p not in (CLI,COMPLETION) and not re.fullmatch(re.escape(LIB)+r"[A-Za-z0-9_-]+\.py",p)
            for p in runtime) or any(not re.fullmatch(re.escape(MAN)+r"man[157]/[A-Za-z0-9_.-]+\.[157]",p) for p in manuals)):
        raise LayoutError("unexpected payload path")
    native= {CLI,LIB+"debsecan-classifier.py"}
    if {p for p,mode in runtime.items() if mode==0o755}!=native or any(m!=0o644 for m in manuals.values()):
        raise LayoutError("unexpected executable or manual mode")
    items=runtime|manuals|{"lynis-validator.awk":0o644}
    sums=expected|man_hashes|{"lynis-validator.awk":VALIDATOR_SHA}
    result=[]
    destinations=set()
    for path in sorted(items):
        data=read_regular(root,path)
        if digest(data)!=sums[path]:
            raise LayoutError("source checksum mismatch: "+path)
        target=destination(path)
        if target in destinations:
            raise LayoutError("duplicate destination")
        destinations.add(target)
        result.append(Entry(path,target,items[path],transform(path,data)))
    return tuple(result)


def project(output,root=ROOT):
    """Create only a new private staging directory. Never overwrite an existing one."""
    if os.geteuid()==0:
        raise LayoutError("build as unprivileged user, not root")
    entries=collect(root)
    output=Path(output)
    output.mkdir(mode=0o700,parents=False,exist_ok=False)
    for entry in entries:
        target=output/entry.destination
        target.parent.mkdir(parents=True,exist_ok=True)
        with target.open("xb") as handle:
            handle.write(entry.data)
        target.chmod(entry.mode)
    manifest_text="".join(f"{digest(e.data)}  {e.destination}\n" for e in sorted(entries,key=lambda e:e.destination))
    with (output/"PAYLOAD-DEB.sha256").open("x",encoding="ascii") as handle:
        handle.write(manifest_text)
    return entries


def main(args=None):
    parser=argparse.ArgumentParser(description="Proiezione payload Debian (laboratorio, senza installazione)")
    parser.add_argument("--output",required=True,type=Path,help="Directory nuova, genitore esistente")
    opts=parser.parse_args(args)
    try:
        entries=project(opts.output)
    except (LayoutError,OSError,UnicodeError) as exc:
        print("[ERROR] "+str(exc),file=sys.stderr)
        return 1
    print("=== PROIEZIONE PAYLOAD DEBIAN D2 ===")
    for e in entries:
        print(f"{e.mode:04o} {e.destination}")
    print(f"File proiettati: {len(entries)}")
    print("Nessuna installazione o modifica dei sorgenti; configurazioni e dati non inclusi.")
    print("Staging:",opts.output)
    return 0


if __name__=="__main__":
    sys.exit(main())
