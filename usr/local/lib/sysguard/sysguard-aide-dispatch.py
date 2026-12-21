"""Operational AIDE alternative runner; requires inherited SYSGuard lock."""
import fcntl
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys

M=runpy.run_path(str(Path(__file__).with_name("sysguard-aide-cycle.py")))
AIDE_PATHS=("/usr/bin/aide","/usr/sbin/aide")


def check_lock(fd):
    directory=os.stat("/run/sysguard",follow_symlinks=False)
    if not stat.S_ISDIR(directory.st_mode) or (directory.st_uid,directory.st_gid,stat.S_IMODE(directory.st_mode))!=(0,0,0o700):
        raise RuntimeError("Directory lock non protetta")
    target=os.stat("/run/sysguard/sysguard.lock",follow_symlinks=False)
    actual=os.fstat(fd)
    if not stat.S_ISREG(target.st_mode) or (target.st_uid,target.st_gid,target.st_nlink,stat.S_IMODE(target.st_mode))!=(0,0,1,0o600):
        raise RuntimeError("Lock non protetto")
    if (target.st_dev,target.st_ino)!=(actual.st_dev,actual.st_ino):
        raise RuntimeError("Descrittore lock non coerente")
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)


def main(args):
    if os.geteuid()!=0 or len(args)!=3:
        return 2
    operation,profile,lock=args
    if operation not in ("init","check","update","compare","promote") or not lock.isdecimal():
        return 2
    os.umask(0o077)
    try:
        check_lock(int(lock))
        store=M["ProfileStore"](profile)
        binary=AIDE_PATHS[0] if os.path.lexists(AIDE_PATHS[0]) else AIDE_PATHS[1]
        if not os.path.isfile(binary) or not os.access(binary,os.X_OK):
            raise RuntimeError("Motore AIDE non disponibile")
        def runner(command,c):
            print("AIDE native "+command+" | "+c.config_path,flush=True)
            return subprocess.run([binary,"--config="+c.config_path,command],
                stderr=subprocess.STDOUT,timeout=3600,check=False).returncode
        def confirm(token,rc):
            print("Promozione profilo:",token.contract.profile,
                  "\nBaseline:",token.contract.baseline,
                  "\nCandidato SHA256:",token.candidate_sha256,flush=True)
            try: answer=input("Confermi promozione del candidato? [s/N]: ")
            except EOFError: return False
            return answer.lower() in ("s","si")
        outcome=M["Cycle"](store,runner,confirm).run(operation)
        print("AIDE multiprofilo:",outcome.status,"| codice nativo:",outcome.native,flush=True)
        return 20 if outcome.status=="cancelled" else outcome.code
    except Exception:
        print("[ERROR] AIDE multiprofilo: operazione non completata; verificare stato e journal.",flush=True)
        return 1


if __name__=="__main__":
    sys.exit(main(sys.argv[1:]))
