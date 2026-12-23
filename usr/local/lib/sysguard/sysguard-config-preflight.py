"""Read-only preflight; never passes selected files to scanners."""
import os
import stat
import runpy
import sys
from pathlib import Path

M = runpy.run_path(str(Path(__file__).with_name("sysguard-config.py")))
CENTRAL = "/usr/local/etc/sysguard/sysguard.conf"
MAX_BYTES = 65536


class TrustError(Exception):
    pass


def check_meta(st, owner, directory):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid != owner or st.st_mode & 0o022:
        raise TrustError("tipo, proprietario o permessi non ammessi")
    if not directory and st.st_nlink != 1:
        raise TrustError("file con link multipli")


def read_checked(path, *, owner=0, contents=False, root="/"):
    """Walk using directory descriptors; reject symlinks and writable ancestors.
    owner is injectable only by unit tests, never by CLI or environment.
    No scanner execution or validation of contents of selected profiles.
    """
    if not path.startswith("/") or any(p in ("", ".", "..") for p in path.split("/")[1:]):
        raise TrustError("percorso non ammesso")
    parts = path.split("/")[1:]
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags)
    try:
        # Production uses root="/" and owner=0; tests use isolated fixtures.
        check_meta(os.fstat(fd), owner, True)
        for part in parts[:-1]:
            child = os.open(part, flags, dir_fd=fd)
            try:
                check_meta(os.fstat(child), owner, True)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        candidate = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        check_meta(candidate, owner, False)
        filefd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW |
                         os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        try:
            before = os.fstat(filefd)
            check_meta(before, owner, False)
            if (candidate.st_dev, candidate.st_ino) != (before.st_dev, before.st_ino):
                raise TrustError("file sostituito durante apertura")
            if not contents:
                return None
            if before.st_size > MAX_BYTES:
                raise TrustError("file centrale troppo grande")
            data = bytearray()
            while len(data) <= MAX_BYTES:
                chunk = os.read(filefd, min(8192, MAX_BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            after = os.fstat(filefd)
            check_meta(after, owner, False)
            if len(data) > MAX_BYTES or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise TrustError("file centrale eccessivo o modificato durante lettura")
            return data.decode("utf-8", errors="strict")
        finally:
            os.close(filefd)
    finally:
        os.close(fd)


def emit(kind, *args, **kwargs):
    # Enabled only by the explicit console entrypoint; no environment override.
    render=globals().get("SYSGUARD_RENDER")
    if render is None:
        print(*args, **kwargs)
    else:
        render(kind, *args, **kwargs)


def preflight(args, central=CENTRAL, reader=read_checked):
    try:
        inv = M["parse_cli"](["--doctor", *args])
    except M["UsageError"] as e:
        emit("error","[ERROR] " + str(e), file=sys.stderr)
        return 2
    emit("title","=== CONFIGURAZIONI SYSGUARD (PREFLIGHT) ===")
    text = None
    try:
        text = reader(central, contents=True)
        state = "available"
    except FileNotFoundError:
        state = "absent"
    except PermissionError:
        state = "unreadable"
    except (OSError, TrustError, UnicodeError):
        emit("error","[ERROR] File centrale non verificabile: tipo, accesso o integrita.")
        return 1
    print("File centrale: " + central)
    emit("error" if state=="unreadable" and os.geteuid()==0 else "reserve" if state=="unreadable" else "plain","Stato: " + state)
    try:
        selected = M["resolve"](inv, state, text)
    except M["ConfigError"] as e:
        emit("error","[ERROR] " + str(e))
        return 1
    rc = (1 if os.geteuid() == 0 else 10) if state == "unreadable" else 0
    for s in selected:
        status = s.status
        if s.mode == "native":
            status = "NATIVE_DELEGATED"
        elif s.path:
            try:
                reader(s.path)
                status = "AIDE_CONTRACT_PENDING" if s.status == "aide_contract_pending" else "METADATA_OK"
            except PermissionError:
                status = "UNVERIFIED_ACCESS"
                rc = 1 if os.geteuid() == 0 or rc == 1 else 10
            except (OSError, TrustError):
                status = "INVALID_PATH"
                rc = 1
        else:
            status = "UNKNOWN"
        if status == "AIDE_CONTRACT_PENDING" and rc != 1:
            rc = 10
        kind=("ok" if status=="METADATA_OK" else "error" if status=="INVALID_PATH" or
              (status=="UNVERIFIED_ACCESS" and os.geteuid()==0) else
              "reserve" if status in ("AIDE_CONTRACT_PENDING","UNVERIFIED_ACCESS","UNKNOWN") else "plain")
        emit("plain", f"{s.module:<10} origine={s.origin:<7} modalita={s.mode:<7} stato=",end="")
        emit(kind,status)
        if s.path:
            print(" " * 11 + "Percorso: " + ascii(s.path))
    print("METADATA_OK: verifica limitata a percorso, proprietario, permessi e tipo.")
    print("NATIVE_DELEGATED: selezione delegata; configurazione nativa non verificata.")
    print("Nessuna validazione semantica, nessun audit, nessuna modifica.")
    emit({0:"ok",10:"reserve",1:"error"}.get(rc,"error"),f"Esito preflight configurazioni: {rc}")
    return rc


if __name__ == "__main__":
    sys.exit(preflight(sys.argv[1:]))
