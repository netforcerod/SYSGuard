#!/usr/bin/python3
"""Build an unprivileged, deterministic binary .deb."""
import argparse
from datetime import datetime, timezone
import gzip
import hashlib
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
LAYOUT=runpy.run_path(str(ROOT/"packaging/sysguard-layout.py"))
TEMPLATE=ROOT/"packaging/debian"
VERSION="2.4.7-1"
APP_VERSION="2.4.7"
FILENAME=f"sysguard_{VERSION}_all.deb"
EPOCH=int(datetime(2026,12,29,tzinfo=timezone.utc).timestamp())
CONFIGS=("aide-sysguard-v2.conf","debsecan.whitelist","sysguard.conf")
DOCS=("copyright","README.Debian")


class BuildError(ValueError):
    pass


def read_template(name):
    return LAYOUT["read_regular"](TEMPLATE,name)


def replace_exact(data,old,new,count):
    if data.count(old)!=count:
        raise BuildError("unexpected version or manual marker")
    return data.replace(old,new)


def candidate(e):
    data=e.data
    path=e.destination
    if path=="usr/bin/sysguard-v2":
        if data.count(b'VERSION="'+APP_VERSION.encode()+b'"')!=1:
            raise BuildError("CLI version mismatch")
    elif path in ("usr/lib/sysguard/sysguard-doctor.py","usr/lib/sysguard/sysguard-platform.py"):
        if data.count(b"SYSGuard v"+APP_VERSION.encode()+b" -")!=1:
            raise BuildError("diagnostic version mismatch")
    elif path.startswith("usr/share/man/"):
        if data.splitlines()[0].count(b'"SYSGuard '+APP_VERSION.encode()+b'"')!=1:
            raise BuildError("manual version mismatch")
        if path.endswith("/sysguard-v2.1") and data.count(br"\-\-plan")!=1:
            raise BuildError("manual plan option mismatch")
        path+=".gz"
        data=gzip.compress(data,compresslevel=9,mtime=0)
    return path,e.mode,data


def write(root,relative,mode,data):
    LAYOUT["checked_relative"](relative)
    path=root/relative
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f:
        f.write(data)
    path.chmod(mode)


def populate(root):
    for entry in LAYOUT["collect"]():
        write(root,*candidate(entry))
    for name in CONFIGS:
        write(root,"etc/sysguard/"+name,0o644,read_template(name))
    for name in DOCS:
        write(root,"usr/share/doc/sysguard/"+name,0o644,read_template(name))
    write(root,"usr/share/doc/sysguard/changelog.Debian.gz",0o644,
          gzip.compress(read_template("changelog"),compresslevel=9,mtime=0))
    for schema in ("REPORT-SCHEMA-v1.json","REPORT-SCHEMA-v2.json","REPORT-SCHEMA-v3.json","REPORT-SCHEMA-v5.json"):
        write(root,"usr/share/doc/sysguard/"+schema,0o644,LAYOUT["read_regular"](ROOT,schema))
    write(root,"DEBIAN/preinst",0o755,read_template("preinst"))
    write(root,"DEBIAN/conffiles",0o644,
          "".join("/etc/sysguard/"+n+"\n" for n in CONFIGS).encode("ascii"))
    files=sorted(p for p in root.rglob("*") if p.is_file() and "DEBIAN" not in p.relative_to(root).parts)
    md5sums="".join(hashlib.md5(p.read_bytes(),usedforsecurity=False).hexdigest()+"  "+
                    p.relative_to(root).as_posix()+"\n" for p in files
                    if p.relative_to(root).as_posix() not in {"etc/sysguard/"+n for n in CONFIGS})
    write(root,"DEBIAN/md5sums",0o644,md5sums.encode("ascii"))
    size=sum((p.stat().st_size+1023)//1024 for p in files)
    control=read_template("control")
    if control.count(b"Version: "+VERSION.encode()+b"\n")!=1:
        raise BuildError("control version mismatch")
    control=replace_exact(control,b"Description:",f"Installed-Size: {size}\nDescription:".encode(),1)
    write(root,"DEBIAN/control",0o644,control)
    for p in root.rglob("*"):
        if p.is_dir():
            p.chmod(0o755)
        os.utime(p,(EPOCH,EPOCH))
    root.chmod(0o755)
    os.utime(root,(EPOCH,EPOCH))


def verify_release_identity():
    # A release identity requires matching development and release manifests.
    # collect() additionally verifies every runtime and manual payload digest.
    for development, stable in (
        ("DEV-PAYLOAD.sha256", "PAYLOAD.sha256"),
        ("DEV-DEPLOY-MANIFEST.tsv", "DEPLOY-MANIFEST.tsv"),
    ):
        if LAYOUT["read_regular"](ROOT, development) != LAYOUT["read_regular"](ROOT, stable):
            raise BuildError("development payload cannot use stable release identity")


def build(output):
    verify_release_identity()
    if os.geteuid()==0:
        raise BuildError("build as unprivileged user, not root")
    output=Path(output)
    if output.name!=FILENAME:
        raise BuildError("expected package filename: "+FILENAME)
    if os.path.lexists(output):
        raise FileExistsError(str(output))
    # Private parent on the same filesystem and exclusive publication.
    with tempfile.TemporaryDirectory(prefix=".sysguard-deb-",dir=output.parent) as tmp:
        root=Path(tmp)/"root"
        root.mkdir()
        populate(root)
        archive=Path(tmp)/FILENAME
        env={"PATH":"/usr/bin:/bin","LC_ALL":"C","TZ":"UTC","SOURCE_DATE_EPOCH":str(EPOCH),"TMPDIR":str(Path(tmp).resolve())}
        subprocess.run(["/usr/bin/dpkg-deb","--root-owner-group","--uniform-compression",
                        "-Zxz","-z6","--build",str(root),str(archive)],
                       check=True,env=env,timeout=120)
        archive.chmod(0o644)
        os.link(archive,output,follow_symlinks=False)
    return hashlib.sha256(output.read_bytes()).hexdigest()


def main():
    parser=argparse.ArgumentParser(description="Build SYSGuard, senza installare")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    try:
        sha=build(args.output)
    except (BuildError,LAYOUT["LayoutError"],OSError,ValueError,subprocess.SubprocessError) as exc:
        print("[ERROR] "+str(exc),file=sys.stderr)
        return 1
    print("SHA256:",sha)
    print("Pacchetto:",args.output)
    print("Nessuna installazione eseguita.")
    return 0


if __name__=="__main__":
    sys.exit(main())
