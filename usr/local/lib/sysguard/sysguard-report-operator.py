#!/usr/bin/python3
"""Operator identity, irreversible privilege reduction and atomic publication."""
import ctypes
import os
import pwd
import re
import stat
from typing import NamedTuple


class OperatorError(ValueError):
    """The invoking unprivileged account cannot be established."""


class Operator(NamedTuple):
    name: str
    uid: int
    gid: int


def numeric_id(value):
    # Linux uid_t/gid_t are unsigned 32-bit; all-ones is a reserved sentinel.
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", value):
        raise OperatorError("Identificativo operatore non valido.")
    result = int(value)
    if result >= 2**32 - 1:
        raise OperatorError("Identificativo operatore fuori intervallo.")
    return result


def resolve_operator():
    """Called in a trusted root process before the report privilege boundary.

    The sudo environment identifies the requested recipient; it is not an
    independent proof of authorization against a hostile root administrator.
    NSS validation rejects mismatched, missing or privileged identities.
    Only the selected uid/gid are returned: no supplementary groups granted.
    """
    if os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0):
        raise OperatorError("Identificazione operatore riservata a root:root.")
    env = os.environ
    name = env.get("SUDO_USER")
    if not name or not name.isprintable():
        raise OperatorError("Identita sudo dell'operatore assente o non valida.")
    uid = numeric_id(env.get("SUDO_UID"))
    gid = numeric_id(env.get("SUDO_GID"))
    try:
        by_uid = pwd.getpwuid(uid)
        by_name = pwd.getpwnam(name)
        if (by_uid.pw_uid != uid or by_name.pw_uid != uid
                or by_uid.pw_name != name or by_name.pw_name != name
                or by_uid.pw_gid != by_name.pw_gid):
            raise OperatorError("Identita sudo non coerente con account di sistema.")
        groups = os.getgrouplist(name, by_uid.pw_gid)
        if gid not in groups:
            raise OperatorError("Gruppo operatore non autorizzato per account.")
    except (KeyError, OSError, OverflowError) as exc:
        raise OperatorError("Account o gruppi operatore non verificabili.") from exc
    return Operator(name, uid, gid)


# Path policy for operator-mode only. Runtime entry is guarded by the
# already-dropped identity; the *_at seams are for synthetic tests.

DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC


def path_components(path):
    if (not isinstance(path, str) or not path.startswith("/")
            or any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in path)):
        raise OperatorError("Percorso report operatore non valido.")
    components = tuple(path[1:].split("/"))
    if any(v in ("", ".", "..") for v in components):
        raise OperatorError("Componenti percorso operatore non valide.")
    try:
        if any(len(os.fsencode(v)) > 255 for v in components):
            raise OperatorError("Componente percorso operatore troppo lunga.")
    except UnicodeError as exc:
        raise OperatorError("Percorso operatore non codificabile.") from exc
    return components


def operator_path(destination):
    """Absolute path, or relative to physical cwd, never HOME/PWD expansion."""
    if not isinstance(destination, str) or not destination:
        raise OperatorError("Destinazione esplicita operatore richiesta.")
    if destination.startswith("/"):
        absolute = destination
    else:
        if destination.startswith("./"):
            destination = destination[2:]
        if not destination or destination.startswith(("/", "~")):
            raise OperatorError("Percorso relativo operatore non valido.")
        try:
            cwd = os.getcwd()
        except OSError as exc:
            raise OperatorError("Directory corrente non verificabile.") from exc
        absolute = cwd.rstrip("/") + "/" + destination
    return "/" + "/".join(path_components(absolute))


def require_dropped_identity(operator):
    if (operator.uid <= 0 or operator.gid <= 0
            or os.getresuid() != (operator.uid,) * 3
            or os.getresgid() != (operator.gid,) * 3
            or os.getgroups()):
        raise OperatorError("Privilegi operatore non ridotti o incoerenti.")


def trusted_operator_dir(fd, uid):
    st = os.fstat(fd)
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid)
            or st.st_mode & 0o022):
        raise OperatorError("Directory destinazione operatore non affidabile.")


def operator_directory_at(root_fd, components, uid):
    """Hold directory fd; never follow links or create any directory."""
    fd = os.dup(root_fd)
    try:
        trusted_operator_dir(fd, uid)
        for part in components:
            if part in ("", ".", "..") or "/" in part:
                raise OperatorError("Componente directory operatore non valida.")
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            try:
                trusted_operator_dir(child, uid)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def operator_preflight_at(root_fd, uid, absolute):
    """Read-only advisory preflight for an already normalized absolute path."""
    parts = path_components(absolute)
    try:
        fd = operator_directory_at(root_fd, parts[:-1], uid)
        try:
            try:
                os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise OperatorError("Destinazione gia esistente; nessuna sovrascrittura.")
            if (os.fstatvfs(fd).f_flag & os.ST_RDONLY or
                    not os.access(".", os.W_OK | os.X_OK, dir_fd=fd,
                                  effective_ids=True)):
                raise OperatorError("Directory destinazione operatore non scrivibile.")
        finally:
            os.close(fd)
    except OperatorError:
        raise
    except OSError as exc:
        raise OperatorError("Destinazione operatore non accessibile o non affidabile.") from exc


def operator_preflight(operator, destination):
    """Read-only preflight in a fully reduced dedicated process."""
    verify_dropped(operator)
    absolute = operator_path(destination)
    fd = os.open("/", DIR_FLAGS)
    try:
        operator_preflight_at(fd, operator.uid, absolute)
    finally:
        os.close(fd)
    return absolute


def _prctl(option, a=0, b=0):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.prctl
    fn.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    fn.restype = ctypes.c_int
    if fn(option, a, b, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl failed")


def _clear_capabilities():
    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]

    class Data(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint32)
                    for name in ("effective", "permitted", "inheritable")]

    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.capset
    fn.argtypes = [ctypes.POINTER(Header), ctypes.POINTER(Data)]
    fn.restype = ctypes.c_int
    if fn(ctypes.byref(Header(0x20080522, 0)), (Data * 2)()) != 0:
        raise OSError(ctypes.get_errno(), "capset failed")


def _proc_status():
    with open("/proc/thread-self/status", encoding="ascii") as stream:
        return dict(line.rstrip("\n").split(":", 1)
                    for line in stream if ":" in line)


def verify_dropped(operator):
    require_dropped_identity(operator)
    try:
        fields = _proc_status()
        if (fields["Uid"].split() != [str(operator.uid)] * 4
                or fields["Gid"].split() != [str(operator.gid)] * 4
                or fields["Groups"].split()
                or fields["NoNewPrivs"].strip() != "1"
                or any(int(fields[k], 16) != 0
                       for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"))):
            raise OperatorError("Confine privilegi operatore non verificato.")
    except (OSError, KeyError, ValueError) as exc:
        raise OperatorError("Confine privilegi operatore non verificabile.") from exc


def drop_privileges(operator):
    """One-way operation for a dedicated single-threaded helper only.

    Caller must close privileged descriptors and load trusted input first.
    On ANY failure the caller must exit, never continue as root.
    """
    if resolve_operator() != operator:
        raise OperatorError("Identita operatore non confermata.")
    try:
        if len(os.listdir("/proc/self/task")) != 1:
            raise OperatorError("Riduzione privilegi richiede processo dedicato.")
        _prctl(38, 1)     # PR_SET_NO_NEW_PRIVS
        _prctl(8, 0)      # PR_SET_KEEPCAPS
        _prctl(47, 4)     # PR_CAP_AMBIENT_CLEAR_ALL
        os.setgroups([])
        os.setresgid(operator.gid, operator.gid, operator.gid)
        os.setresuid(operator.uid, operator.uid, operator.uid)
        _clear_capabilities()
        verify_dropped(operator)
    except (OSError, AttributeError) as exc:
        raise OperatorError("Riduzione privilegi operatore fallita.") from exc


def _check_file(st, operator, links):
    if (not stat.S_ISREG(st.st_mode)
            or stat.S_IMODE(st.st_mode) != 0o600
            or (st.st_uid, st.st_gid) != (operator.uid, operator.gid)
            or st.st_nlink != links):
        raise OperatorError("Metadati report operatore non conformi.")


def operator_publish_at(root_fd, operator, absolute, data):
    """Internal fixture seam; production caller must verify reduced identity."""
    if not isinstance(data, bytes) or not 0 < len(data) <= 1024 * 1024:
        raise OperatorError("Dimensione o contenuto report operatore non valido.")
    parts = path_components(absolute)
    directory = tmp = None
    linked = False
    try:
        operator_preflight_at(root_fd, operator.uid, absolute)
        directory = operator_directory_at(root_fd, parts[:-1], operator.uid)
        # No named temporary file in an operator-controlled directory.
        # O_TMPFILE support is mandatory; no less safe fallback.
        tmp = os.open(".", os.O_TMPFILE | os.O_WRONLY | os.O_CLOEXEC,
                      0o600, dir_fd=directory)
        os.fchown(tmp, operator.uid, operator.gid)
        os.fchmod(tmp, 0o600)
        _check_file(os.fstat(tmp), operator, 0)
        remaining = memoryview(data)
        while remaining:
            n = os.write(tmp, remaining)
            if n <= 0:
                raise OSError("short write")
            remaining = remaining[n:]
        os.fsync(tmp)
        # Linux linkat through procfd; no replacement even if a name races us.
        try:
            os.link("/proc/self/fd/" + str(tmp), parts[-1],
                    dst_dir_fd=directory, follow_symlinks=True)
        except FileExistsError as exc:
            raise OperatorError("Destinazione gia esistente; nessuna sovrascrittura.") from exc
        linked = True
        os.fsync(directory)
        current = operator_directory_at(root_fd, parts[:-1], operator.uid)
        try:
            if not os.path.samestat(os.fstat(current), os.fstat(directory)):
                raise OperatorError("Directory destinazione cambiata.")
            published = os.stat(parts[-1], dir_fd=current, follow_symlinks=False)
            _check_file(published, operator, 1)
            if not os.path.samestat(published, os.fstat(tmp)):
                raise OperatorError("Voce report cambiata.")
        finally:
            os.close(current)
    except (OSError, OperatorError, AttributeError) as exc:
        if linked:
            # Never unlink a name in a mutable directory: it may be unrelated.
            raise OperatorError("Report collegato; verifica finale fallita, destinazione da verificare.") from exc
        if isinstance(exc, OperatorError):
            raise
        raise OperatorError("Pubblicazione operatore fallita (filesystem o accesso non supportato).") from exc
    finally:
        if tmp is not None:
            os.close(tmp)
        if directory is not None:
            os.close(directory)
    return absolute


def operator_publish(operator, destination, data):
    verify_dropped(operator)
    absolute = operator_path(destination)
    fd = os.open("/", DIR_FLAGS)
    try:
        return operator_publish_at(fd, operator, absolute, data)
    finally:
        os.close(fd)
