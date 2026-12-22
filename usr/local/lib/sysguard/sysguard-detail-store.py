#!/usr/bin/python3
"""B1: private, per-audit storage of scanner evidence (no truncation)."""
import os
import re
import stat
import sys
import uuid

BASE = ("var", "log", "sysguard", "details")
MANAGED = 2  # only create sysguard/details, never arbitrary parents
NAMES = frozenset(("debsecan-raw.log", "debsecan-analysis.log",
                   "debsecan-ignore.log", "oval-scan.log",
                   "oval-details.jsonl", "correlation.log"))
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
SOURCE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
NEW_FLAGS = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class DetailError(RuntimeError):
    pass


def trusted_dir(fd, uid, gid, private=False):
    st = os.fstat(fd)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or st.st_mode & 0o022
            or (private and (stat.S_IMODE(st.st_mode) != 0o700 or st.st_gid != gid))):
        raise DetailError("Directory dettagli non affidabile.")


def open_base(root_fd, uid, gid, create=False):
    fd = os.dup(root_fd)
    try:
        trusted_dir(fd, uid, gid)
        for i, part in enumerate(BASE):
            created = False
            try:
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create or i < MANAGED:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    created = True
                except FileExistsError:
                    pass
                child = os.open(part, DIR_FLAGS, dir_fd=fd)
            try:
                trusted_dir(child, uid, gid)
                if created:
                    os.fchown(child, uid, gid)
                    os.fchmod(child, 0o700)
                    os.fsync(child)
                    os.fsync(fd)
                trusted_dir(child, uid, gid, private=(i == len(BASE)-1))
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def valid_run(run_id):
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", run_id):
        raise DetailError("Identificativo dettagli non valido.")
    return run_id


def create_at(root_fd, uid, gid):
    base = open_base(root_fd, uid, gid, create=True)
    try:
        run_id = uuid.uuid4().hex
        os.mkdir(run_id, 0o700, dir_fd=base)
        fd = os.open(run_id, DIR_FLAGS, dir_fd=base)
        try:
            trusted_dir(fd, uid, gid)
            os.fchown(fd, uid, gid)
            os.fchmod(fd, 0o700)
            trusted_dir(fd, uid, gid, private=True)
            os.fsync(fd)
            os.fsync(base)
        finally:
            os.close(fd)
        return run_id
    finally:
        os.close(base)


def open_run(root_fd, uid, gid, run_id):
    valid_run(run_id)
    base = open_base(root_fd, uid, gid)
    try:
        fd = os.open(run_id, DIR_FLAGS, dir_fd=base)
        try:
            trusted_dir(fd, uid, gid, private=True)
        except BaseException:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(base)


def source_stat(st, uid):
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise DetailError("Sorgente dettagli non privata.")


def source_identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def write_all(fd, data):
    pending = memoryview(data)
    while pending:
        n = os.write(fd, pending)
        if n <= 0:
            raise OSError("Scrittura incompleta")
        pending = pending[n:]


def save_at(root_fd, uid, gid, run_id, name, source):
    if name not in NAMES:
        raise DetailError("Nome artefatto dettagli non ammesso.")
    directory = open_run(root_fd, uid, gid, run_id)
    src = dst = None
    temp = ".detail-" + uuid.uuid4().hex + ".tmp"
    created = linked = False
    try:
        src = os.open(source, SOURCE_FLAGS)
        before = os.fstat(src)
        source_stat(before, uid)
        dst = os.open(temp, NEW_FLAGS, 0o600, dir_fd=directory)
        created = True
        os.fchown(dst, uid, gid)
        os.fchmod(dst, 0o600)
        written = 0
        while True:
            data = os.read(src, 128 * 1024)
            if not data:
                break
            write_all(dst, data)
            written += len(data)
        after = os.fstat(src)
        source_stat(after, uid)
        if source_identity(before) != source_identity(after) or written != before.st_size:
            raise DetailError("Sorgente dettagli modificata durante la copia.")
        os.fsync(dst)
        st = os.fstat(dst)
        source_stat(st, uid)
        if st.st_gid != gid or st.st_size != written:
            raise DetailError("Metadati destinazione dettagli incoerenti.")
        os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory,
                follow_symlinks=False)
        linked = True
        os.unlink(temp, dir_fd=directory)
        created = False
        os.fsync(directory)
    except (OSError, DetailError) as exc:
        # Keep published evidence on a post-link failure, signal uncertainty.
        if linked:
            raise DetailError("Dettagli collegati; persistenza non confermata.") from exc
        if isinstance(exc, FileExistsError):
            raise DetailError("Artefatto dettagli gia esistente; nessuna sovrascrittura.") from exc
        raise
    finally:
        if src is not None:
            os.close(src)
        if dst is not None:
            os.close(dst)
        try:
            if created:
                os.unlink(temp, dir_fd=directory)
        finally:
            os.close(directory)
    return "/" + "/".join(BASE + (run_id, name))


def main(args):
    if os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0):
        print("[ERROR] Archiviazione dettagli riservata a root:root.", file=sys.stderr)
        return 2
    try:
        fd = os.open("/", DIR_FLAGS)
        try:
            if args == ["create"]:
                print(create_at(fd, 0, 0))
            elif len(args) == 4 and args[0] == "save":
                print(save_at(fd, 0, 0, *args[1:]))
            else:
                return 2
        finally:
            os.close(fd)
        return 0
    except (OSError, DetailError) as exc:
        print("[ERROR] Archivio dettagli: " + str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
