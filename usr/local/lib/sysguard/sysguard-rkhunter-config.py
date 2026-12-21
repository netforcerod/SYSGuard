"""rkhunter 1.4.6 explicit profile metadata. No scanner execution."""
import os
import re
import runpy
import sys
from pathlib import Path

M = runpy.run_path(str(Path(__file__).with_name("sysguard-config-preflight.py")))
TrustError = M["TrustError"]
SAFE = re.compile(r"/[A-Za-z0-9._/-]+", re.ASCII)


def profile_files(path, *, root="/", owner=0):
    # rkhunter 1.4.6 internally handles companion filenames using shell
    # word splitting. Restrict explicit profile paths for this adapter.
    if not SAFE.fullmatch(path) or any(p in ("", ".", "..") for p in path.split("/")[1:]):
        raise TrustError("percorso rkhunter non supportato")
    parent, name = path.rsplit("/", 1)
    if name == "rkhunter.conf.local" or parent.endswith("/rkhunter.d"):
        raise TrustError("selezionare il file principale, non un frammento")
    read = lambda p: M["read_checked"](p, root=root, owner=owner)
    read(path)
    files = [path]
    local = parent + "/rkhunter.conf.local"
    try:
        read(local)
    except FileNotFoundError:
        pass
    else:
        files.append(local)

    folder = parent + "/rkhunter.d"
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(root, flags)
    try:
        M["check_meta"](os.fstat(fd), owner, True)
        for part in folder.split("/")[1:]:
            try:
                child = os.open(part, flags, dir_fd=fd)
            except FileNotFoundError:
                return files
            try:
                M["check_meta"](os.fstat(child), owner, True)
            except BaseException:
                os.close(child)
                raise
            os.close(fd)
            fd = child
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".conf") or name.startswith("."):
                continue
            fragment = folder + "/" + name
            if not SAFE.fullmatch(fragment):
                raise TrustError("nome frammento rkhunter non supportato")
            read(fragment)
            files.append(fragment)
    finally:
        os.close(fd)
    return files


def main(args):
    if len(args) != 1:
        return 2
    try:
        files = profile_files(args[0])
    except (OSError, TrustError):
        print("[ERROR] rkhunter: famiglia di configurazioni non verificabile.", file=sys.stderr)
        return 1
    print("=== METADATI CONFIGURAZIONI RKHUNTER ===")
    for path in files:
        print("METADATA_OK | " + path)
    print("Verifica metadati completata; semantica e database non verificati.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
