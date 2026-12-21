"""Lynis explicit profile metadata only; no scanner execution."""
import re
import runpy
import sys
from pathlib import Path

M=runpy.run_path(str(Path(__file__).with_name("sysguard-config-preflight.py")))
TrustError=M["TrustError"]
SAFE=re.compile(r"/[A-Za-z0-9._/-]+",re.ASCII)


def verify_profile(path, *, root="/", owner=0):
    # Lynis internally iterates profile lists with shell word splitting.
    if not SAFE.fullmatch(path) or not path.endswith(".prf"):
        raise TrustError("percorso profilo Lynis non supportato")
    M["read_checked"](path,root=root,owner=owner)
    return path


def main(args):
    if len(args)!=1:
        return 2
    try:
        path=verify_profile(args[0])
    except (OSError,TrustError):
        print("[ERROR] Lynis: profilo esplicito non verificabile.",file=sys.stderr)
        return 1
    print("METADATA_OK | "+path)
    print("Profilo esplicito: metadati verificati, caricamento non certificato.")
    return 0


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
