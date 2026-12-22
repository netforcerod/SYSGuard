#!/usr/bin/python3
"""C4: private TXT/JSON publication, atomic and no overwrite (Linux dir_fd)."""
from datetime import datetime, timezone
import os
import json
from pathlib import Path
import re
import runpy
import stat
import uuid

HERE=Path(__file__).resolve().parent
R=runpy.run_path(str(HERE/"sysguard-report-render.py"))
DEFAULT_DIR=("var","log","sysguard","reports")
MAX_BYTES=1024*1024
DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
FILE_FLAGS=os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC

class PublicationError(RuntimeError):
    def __init__(self,message,*,uncertain=False):
        super().__init__(message)
        self.uncertain=uncertain

def split_absolute(path):
    if not isinstance(path,str) or not path.startswith("/") or any(ord(c)<32 or 127<=ord(c)<=159 for c in path):
        raise PublicationError("Percorso assoluto non valido.")
    components=path[1:].split("/")
    if any(v in ("",".","..") for v in components):
        raise PublicationError("Componenti percorso non valide.")
    try:
        if any(len(os.fsencode(v))>255 for v in components):
            raise PublicationError("Componente percorso troppo lunga.")
    except UnicodeError:
        raise PublicationError("Percorso non codificabile.") from None
    return tuple(components)

def default_name(report,fmt="txt"):
    if fmt not in ("txt","json"): raise PublicationError("Formato report non valido.")
    host=re.sub(r"[^A-Za-z0-9._-]+","_",report["host"]).strip("._-")[:48] or "host"
    stamp=datetime.fromisoformat(report["started_utc"].replace("Z","+00:00")).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"sysguard-{host}-{stamp}-{report['run_id']}.{fmt}"

def trusted_dir(fd,owner,*,private=False,group=None):
    st=os.fstat(fd)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=owner or st.st_mode&0o022:
        raise PublicationError("Directory non affidabile.")
    if private and (stat.S_IMODE(st.st_mode)!=0o700 or st.st_gid!=group):
        raise PublicationError("Directory report non privata.")

def descend(root_fd,components,owner,group,*,managed=False,probe=False):
    """Return a held descriptor; never follow links or create arbitrary directories."""
    fd=os.dup(root_fd)
    try:
        trusted_dir(fd,owner)
        for i,name in enumerate(components):
            created=False
            can_create=managed and tuple(components)==DEFAULT_DIR and i>=2
            try:
                child=os.open(name,DIR_FLAGS,dir_fd=fd)
            except FileNotFoundError:
                if not can_create: raise
                # During preflight the managed suffix may be absent.
                # Return the deepest existing trusted parent, without mkdir.
                if probe: return fd
                try:
                    os.mkdir(name,0o700,dir_fd=fd)
                    created=True
                except FileExistsError:
                    pass
                child=os.open(name,DIR_FLAGS,dir_fd=fd)
            try:
                trusted_dir(child,owner)
                if created:
                    os.fchown(child,owner,group)
                    os.fchmod(child,0o700)
                    os.fsync(child)
                    os.fsync(fd)
                if managed and i==len(components)-1:
                    trusted_dir(child,owner,private=True,group=group)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd=child
        return fd
    except BaseException:
        os.close(fd)
        raise

def preflight_at(root_fd,owner,group,destination=None):
    """Read-only advisory preflight, using the same trusted path walk as publish."""
    managed=destination is None
    parts=DEFAULT_DIR if managed else split_absolute(destination)
    try:
        fd=descend(root_fd,parts if managed else parts[:-1],owner,group,
                   managed=managed,probe=True)
        try:
            if not managed:
                try:
                    os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise PublicationError("Destinazione gia esistente; nessuna sovrascrittura.")
            # Effective permissions, anchored to the open directory.
            if (os.fstatvfs(fd).f_flag & os.ST_RDONLY or
                    not os.access(".",os.W_OK|os.X_OK,dir_fd=fd,effective_ids=True)):
                raise PublicationError("Directory destinazione non scrivibile.")
        finally:
            os.close(fd)
    except PublicationError:
        raise
    except OSError:
        raise PublicationError("Destinazione report non accessibile o non affidabile.") from None

def preflight(destination=None):
    if os.geteuid()!=0:
        raise PublicationError("Verifica destinazione operativa riservata a root.")
    fd=os.open("/",DIR_FLAGS)
    try:
        preflight_at(fd,0,0,destination)
    finally:
        os.close(fd)

def write_all(fd,data):
    view=memoryview(data)
    while view:
        n=os.write(fd,view)
        if n<=0: raise OSError("Scrittura incompleta")
        view=view[n:]

def same_inode(dir_fd,name,identity):
    st=os.stat(name,dir_fd=dir_fd,follow_symlinks=False)
    return (st.st_dev,st.st_ino)==identity and stat.S_ISREG(st.st_mode)

def atomic_publish(dir_fd,name,data,owner,group):
    """Publish a complete file by no-replace hard-link; cleanup on failures."""
    if not data or len(data)>MAX_BYTES:
        raise PublicationError("Dimensione report non valida.")
    tmp=".sysguard-report-"+uuid.uuid4().hex+".tmp"
    fd=None; created=False; linked=False; identity=None
    try:
        fd=os.open(tmp,FILE_FLAGS,0o600,dir_fd=dir_fd)
        created=True
        os.fchown(fd,owner,group)
        os.fchmod(fd,0o600)
        st=os.fstat(fd)
        identity=(st.st_dev,st.st_ino)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=owner or st.st_gid!=group or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise OSError("Metadati file temporaneo incoerenti")
        write_all(fd,data)
        os.fsync(fd)
        closing=fd
        fd=None
        os.close(closing)
        if not same_inode(dir_fd,tmp,identity):
            raise OSError("Identita temporaneo non confermata")
        # linkat is atomic and refuses any existing final directory entry,
        # including a symlink, directory or hardlink. No replacement fallback.
        os.link(tmp,name,src_dir_fd=dir_fd,dst_dir_fd=dir_fd,follow_symlinks=False)
        linked=True
        os.unlink(tmp,dir_fd=dir_fd)
        created=False
        os.fsync(dir_fd)
    except BaseException as exc:
        # Post-link failure: attempt rollback only if the final inode is ours.
        # If cleanup/durability cannot be confirmed, surface uncertainty.
        uncertain=False
        if linked:
            try:
                if same_inode(dir_fd,name,identity):
                    os.unlink(name,dir_fd=dir_fd)
                else:
                    uncertain=True
            except FileNotFoundError:
                pass
            except OSError:
                uncertain=True
        if created:
            try:
                os.unlink(tmp,dir_fd=dir_fd)
            except FileNotFoundError:
                pass
            except OSError:
                uncertain=True
        if created or linked:
            try: os.fsync(dir_fd)
            except OSError: uncertain=True
        if isinstance(exc,(KeyboardInterrupt,SystemExit)):
            raise
        if isinstance(exc,FileExistsError) and not linked and not uncertain:
            raise PublicationError("Destinazione gia esistente; nessuna sovrascrittura.") from None
        raise PublicationError("Pubblicazione report fallita; verificare la destinazione." if uncertain else "Pubblicazione report fallita.",uncertain=uncertain) from None
    finally:
        if fd is not None: os.close(fd)

def serialize(report,fmt="txt"):
    report=R["verified"](report)
    if fmt=="txt":
        return R["plain"](report).encode("utf-8")
    if fmt=="json":
        return (json.dumps(report,ensure_ascii=False,allow_nan=False,indent=2,sort_keys=True)+"\n").encode("utf-8")
    raise PublicationError("Formato report non valido.")

def publish_at(report,root_fd,owner,group,destination=None,*,fmt="txt"):
    """Internal sandbox seam. Production entry always uses / and root ownership."""
    report=R["verified"](report)
    data=serialize(report,fmt)
    if len(data)>MAX_BYTES:
        raise PublicationError("Dimensione report non valida.")
    managed=destination is None
    parts=DEFAULT_DIR+(default_name(report,fmt),) if managed else split_absolute(destination)
    try:
        fd=descend(root_fd,parts[:-1],owner,group,managed=managed)
        try:
            atomic_publish(fd,parts[-1],data,owner,group)
        finally:
            os.close(fd)
    except PublicationError:
        raise
    except OSError:
        raise PublicationError("Destinazione report non accessibile o non affidabile.") from None
    return "/"+"/".join(parts)

def publish(report,destination=None,*,fmt="txt"):
    if os.geteuid()!=0:
        raise PublicationError("Pubblicazione operativa riservata a root.")
    fd=os.open("/",DIR_FLAGS)
    try:
        return publish_at(report,fd,0,0,destination,fmt=fmt)
    finally:
        os.close(fd)
