"""Read-only inventory of legacy and managed AIDE stores; no scanner execution."""
import contextlib
import fcntl
import os
from pathlib import Path
import re
import runpy
import stat
import sys
from datetime import datetime, timezone

HERE = Path(__file__).parent
S = runpy.run_path(str(HERE / "sysguard-aide-store.py"))
C, P, Store = S["C"], S["P"], S["Store"]
MANAGED = C["MANAGED"]
LEGACY_CONF = C["LEGACY"]
LEGACY_DIR = "/var/lib/sysguard/aide"
LEGACY_DB = "aide-custom-v2.db"
LOCK_DIR = "/run/sysguard"
LOCK_NAME = "sysguard.lock"
PROFILE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}", re.ASCII)
BACKUP = re.compile(r"aide\.db(\.json)?\.bak-([0-9a-f]{32})", re.ASCII)


@contextlib.contextmanager
def directory(path, root="/", owner=0, private=()):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags)
    try:
        P["check_meta"](os.fstat(fd), owner, True)
        current = ""
        for part in path.split("/")[1:]:
            current += "/" + part
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            P["check_meta"](st, owner, True)
            if current in private and stat.S_IMODE(st.st_mode) != 0o700:
                raise ValueError("directory privata non 0700")
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def snapshot_lock(root="/", owner=0):
    """No creation, chmod or other mutation; lock missing => provisional inventory."""
    fd = None
    status = "UNSYNCHRONIZED"
    try:
        try:
            with directory(LOCK_DIR, root, owner, (LOCK_DIR,)) as d:
                st = os.stat(LOCK_NAME, dir_fd=d, follow_symlinks=False)
                P["check_meta"](st, owner, False)
                if stat.S_IMODE(st.st_mode) != 0o600 or st.st_gid != owner:
                    raise ValueError("lock non protetto")
                fd = os.open(LOCK_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=d)
                opened = os.fstat(fd)
                P["check_meta"](opened, owner, False)
                if (opened.st_dev, opened.st_ino, opened.st_gid, stat.S_IMODE(opened.st_mode)) != (st.st_dev, st.st_ino, owner, 0o600):
                    raise ValueError("lock cambiato")
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    status = "BUSY"
                else:
                    status = "LOCKED"
        except FileNotFoundError:
            pass
        except (OSError, ValueError, P["TrustError"]):
            status = "INVALID_LOCK"
        yield status
        if status == "LOCKED":
            with directory(LOCK_DIR, root, owner, (LOCK_DIR,)) as d:
                now = os.stat(LOCK_NAME, dir_fd=d, follow_symlinks=False)
                original = os.fstat(fd)
                if (now.st_dev, now.st_ino, now.st_uid, now.st_gid, stat.S_IMODE(now.st_mode), now.st_nlink) != (original.st_dev, original.st_ino, owner, owner, 0o600, 1):
                    raise ValueError("lock sostituito durante inventario")
    finally:
        if fd is not None:
            os.close(fd)


def item(name, status, code, **fields):
    return dict(name=name, status=status, code=code, **fields)


def details(store, fd, name, digest):
    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    store.private(st)
    return dict(filename=name, bytes=st.st_size, sha256=digest,
                mtime_utc=datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat())


def legacy(root, owner):
    store = Store(LEGACY_CONF, root=root, owner=owner)
    try:
        try:
            P["read_checked"](LEGACY_CONF, root=root, owner=owner)
            config = True
        except FileNotFoundError:
            config = False
        with directory(LEGACY_DIR, root, owner, (LEGACY_DIR,)) as fd:
            bh = store.read(fd, LEGACY_DB) if store.exists(fd, LEGACY_DB) else None
            ch = store.read(fd, LEGACY_DB + ".out") if store.exists(fd, LEGACY_DB + ".out") else None
            fields = dict(config=LEGACY_CONF if config else None, directory=LEGACY_DIR,
                          baseline=details(store, fd, LEGACY_DB, bh) if bh else None,
                          candidate=details(store, fd, LEGACY_DB + ".out", ch) if ch else None,
                          backup_count=sum(n.startswith(LEGACY_DB+".bak-") for n in os.listdir(fd)),
                          backup_integrity="NOT_ATTESTED")
            if not config and (bh or ch):
                return item("legacy", "LEGACY_INCONSISTENT", 1, **fields)
            return item("legacy", "LEGACY_PRESENT_NON_ATTESTED" if bh else "LEGACY_NO_BASELINE",
                        10 if ch or (config and not bh) else 0, **fields)
    except FileNotFoundError:
        return item("legacy", "LEGACY_NO_BASELINE" if config else "LEGACY_NOT_CONFIGURED",
                    10 if config else 0, config=LEGACY_CONF if config else None)
    except (OSError, ValueError, P["TrustError"], S["Error"], OverflowError):
        return item("legacy", "LEGACY_UNVERIFIED", 1)


def managed_profile(name, root, owner):
    # A name alone is not a registration. The provenance record supplies the
    # config path; empty directories have no attested configuration.
    path = MANAGED + "/" + name
    fields = dict(directory=path)
    try:
        with directory(path, root, owner, (MANAGED, path)) as fd:
            scratch = Store("", root=root, owner=owner)
            names = set(os.listdir(fd))
            if S["JOURNAL"] in names:
                return item(name, "JOURNAL_PENDING", 1, **fields)
            if any(n.startswith(".record-") for n in names):
                return item(name, "INCOMPLETE_RECORD", 1, **fields)
            for data, meta in ((S["BASE"], S["BASE_META"]), (S["OUT"], S["OUT_META"])):
                if (data in names) != (meta in names):
                    return item(name, "ORPHAN_DATA", 1, **fields)
            backup_names = {n for n in names if n.startswith(("aide.db.bak-", "aide.db.json.bak-"))}
            if not ({S["BASE_META"], S["OUT_META"]} & names):
                return item(name, "UNATTESTED_DIRECTORY" if not backup_names else "ORPHAN_BACKUP",
                            10 if not backup_names else 1, **fields)
            record = scratch.read(fd, S["BASE_META"] if S["BASE_META"] in names else S["OUT_META"], as_json=True)
            if not isinstance(record, dict) or not C["path_ok"](record.get("config_path")):
                raise ValueError("record senza percorso valido")
            store = Store(record["config_path"], root=root, owner=owner)
            contract = store.contract()
            if contract.directory != path or contract.profile != name:
                raise ValueError("record di altro profilo")
            bh, bm = store.baseline(fd, contract)
            ch, cm = store.pair(fd, S["OUT"], S["OUT_META"])
            if ch is not None:
                C["verify_candidate"](contract, cm, bh, ch, bm)
            backup_ids = set()
            for n in backup_names:
                m = BACKUP.fullmatch(n)
                if not m:
                    raise ValueError("nome backup non ammesso")
                backup_ids.add(m.group(2))
            if backup_ids and bh is None:
                raise ValueError("backup senza baseline")
            for suffix in backup_ids:
                data, meta = "aide.db.bak-"+suffix, "aide.db.json.bak-"+suffix
                if data not in backup_names or meta not in backup_names:
                    raise ValueError("backup orfano")
                C["verify_baseline"](contract, store.read(fd, meta, as_json=True), store.read(fd, data))
            fields.update(config=contract.config_path, config_sha256=contract.config_sha256,
                          baseline=details(store, fd, S["BASE"], bh) if bh else None,
                          candidate=details(store, fd, S["OUT"], ch) if ch else None,
                          backup_count=len(backup_ids), backup_integrity="VERIFIED")
            if store.contract() != contract or set(os.listdir(fd)) != names:
                raise ValueError("profilo cambiato durante inventario")
            if ch is not None:
                return item(name, "CANDIDATE_PRESENT" if bh else "INITIAL_CANDIDATE", 10, **fields)
            return item(name, "BASELINE_VALID", 0, **fields)
    except (OSError, ValueError, P["TrustError"], S["Error"], TypeError, RecursionError, OverflowError):
        return item(name, "INCONSISTENT_OR_UNVERIFIED", 1, directory=path)


def inventory(root="/", owner=0):
    with snapshot_lock(root, owner) as lock:
        if lock in ("BUSY", "INVALID_LOCK"):
            return lock, [], 10 if lock == "BUSY" else 1
        items = [legacy(root, owner)]
        try:
            with directory(MANAGED, root, owner, (MANAGED,)) as fd:
                names = sorted(os.listdir(fd))
                for name in names:
                    if not PROFILE.fullmatch(name):
                        items.append(item(ascii(name), "INVALID_ENTRY", 1))
                    else:
                        items.append(managed_profile(name, root, owner))
                if sorted(os.listdir(fd)) != names:
                    items.append(item("managed", "DIRECTORY_CHANGED", 1))
        except FileNotFoundError:
            pass
        except (OSError, ValueError, P["TrustError"]):
            items.append(item("managed", "INACCESSIBLE", 1))
        codes = [x["code"] for x in items]
        rc = 1 if 1 in codes else 10 if 10 in codes or lock != "LOCKED" else 0
    return lock, items, rc


def emit(kind, *args, **kwargs):
    # Enabled only by the explicit console entrypoint; no environment override.
    render=globals().get("SYSGUARD_RENDER")
    if render is None:
        print(*args, **kwargs)
    else:
        render(kind, *args, **kwargs)


def main(args):
    if args not in ([], ["--verbose"]):
        emit("error","[ERROR] Uso: --list-aide-profiles [--verbose]", file=sys.stderr)
        return 2
    emit("title","=== INVENTARIO PROFILI AIDE ===")
    if os.geteuid() != 0:
        emit("reserve","UNVERIFIED_ACCESS: privilegi insufficienti per inventario privato.")
        emit("reserve","[WARNING] Rieseguire il comando come root (ad esempio con sudo).")
        return 10
    try:
        lock, items, rc = inventory()
    except (OSError, ValueError, P["TrustError"]):
        emit("error","[ERROR] Snapshot non verificabile.")
        return 1
    emit("error" if lock=="INVALID_LOCK" else "reserve" if lock in ("UNSYNCHRONIZED","BUSY") else "plain","Snapshot:", lock)
    if lock == "UNSYNCHRONIZED":
        emit("reserve","[WARNING] Lock assente: fotografia non sincronizzata; stati provvisori.")
    if lock == "BUSY":
        emit("reserve","[WARNING] SYSGuard impegnato; riprovare al termine.")
    if lock == "INVALID_LOCK":
        emit("error","[ERROR] Lock non verificabile.")
    for row in items:
        scope = "legacy" if row["status"].startswith("LEGACY_") else "gestito"
        kind=("error" if row["code"]==1 else "ok" if row["status"]=="BASELINE_VALID" else
              "warning" if row["status"] in ("CANDIDATE_PRESENT","INITIAL_CANDIDATE") else
              "reserve" if row["code"]==10 or lock=="UNSYNCHRONIZED" else "plain")
        if lock=="UNSYNCHRONIZED" and kind=="ok": kind="reserve"
        emit(kind, f'{scope} | {row["name"]} | {row["status"]}')
        if args:
            for k, v in row.items():
                if k in ("name", "status", "code"):
                    continue
                if isinstance(v, dict):
                    print(f"  {k}:")
                    for key, value in v.items():
                        print(f"    {key}: {ascii(value)}")
                else:
                    print(f"  {k}: {ascii(v)}")
    emit({0:"ok",10:"reserve",1:"error"}.get(rc,"error"),f"Voci censite: {len(items)}; esito inventario: {rc}")
    print("Inventario di integrita/provenienza; nessuna scansione o verifica della copertura AIDE.")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
