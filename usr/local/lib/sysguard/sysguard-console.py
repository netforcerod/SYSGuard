"""Explicit, text-only rendering for the three read-only diagnostic entrypoints."""
from pathlib import Path
import runpy
import sys

ALLOWED={"sysguard-platform.py","sysguard-config-preflight.py","sysguard-aide-inventory.py","sysguard-doctor.py"}
COLORS={"ok":"1;92","warning":"93","error":"31","title":"1;96"}

def renderer(stdout, stderr, orange):
    def emit(kind, *args, file=None, sep=" ", end="\n", flush=False):
        target=sys.stdout if file is None else file
        enabled=stderr if target is sys.stderr else stdout if target is sys.stdout else False
        code=orange if kind=="reserve" else COLORS.get(kind)
        if enabled and code:
            text=sep.join(str(arg) for arg in args)
            print("\x1b["+code+"m"+text+"\x1b[0m",file=target,end=end,flush=flush)
        else:
            print(*args,file=target,sep=sep,end=end,flush=flush)
    return emit

def main(args):
    if (len(args)<4 or args[0] not in ("0","1") or args[1] not in ("0","1")
        or args[2] not in ("93","38;5;208") or args[3] not in ALLOWED):
        print("[ERROR] Invocazione renderer non valida.",file=sys.stderr)
        return 2
    stdout,stderr,orange,name,*rest=args
    # --backend is machine-readable (and never dispatched here).
    if name=="sysguard-platform.py" and rest not in (["--system-info"],["--doctor"]):
        print("[ERROR] Renderer non applicabile alla diagnostica richiesta.",file=sys.stderr)
        return 2
    if name=="sysguard-doctor.py" and rest not in (["--doctor"],["--doctor","--plan"]):
        print("[ERROR] Invocazione Doctor non valida.",file=sys.stderr)
        return 2
    target=Path(__file__).with_name(name)
    if not target.is_file():
        print("[ERROR] Helper diagnostica non disponibile.",file=sys.stderr)
        return 1
    old_argv=sys.argv
    try:
        sys.argv=[str(target),*rest]
        runpy.run_path(str(target),run_name="__main__",
                       init_globals={"SYSGUARD_RENDER":renderer(stdout=="1",stderr=="1",orange)})
    finally:
        sys.argv=old_argv
    return 0

if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
