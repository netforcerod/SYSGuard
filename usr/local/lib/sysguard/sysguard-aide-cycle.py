"""A4c3: internal AIDE cycle + journaled promotion, scanner-injected tests.
No CLI, no real scanner binding, requires an external exclusive lock
before any use on real data. Interrupted promotions remain blocked.
"""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import runpy
import secrets

S=runpy.run_path(str(Path(__file__).with_name("sysguard-aide-store.py")))
C=S["C"]
Error=S["Error"]
Store=S["Store"]
BASE=S["BASE"]
OUT=S["OUT"]
BASE_META=S["BASE_META"]
OUT_META=S["OUT_META"]
JOURNAL=S["JOURNAL"]


@dataclass(frozen=True)
class Promotion:
    contract: object
    baseline_sha256: str | None
    candidate_sha256: str


@dataclass(frozen=True)
class Outcome:
    code: int
    native: int | None
    status: str


class ProfileStore(Store):
    def prepare_promotion(self):
        c,bh,ch=self.state()
        if ch is None:
            raise Error("Candidato attestato assente")
        return Promotion(c,bh,ch)

    def backup_copy(self,fd,src,dst):
        """Independent, exclusive backup; never a hardlink."""
        expected=self.read(fd,src)
        source=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            self.private(os.fstat(source))
            target=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
            try:
                os.fchmod(target,0o600)
                h=hashlib.sha256()
                while True:
                    data=os.read(source,65536)
                    if not data: break
                    h.update(data)
                    view=memoryview(data)
                    while view:
                        n=os.write(target,view)
                        if n<=0: raise Error("Backup incompleto")
                        view=view[n:]
                os.fsync(target)
            finally:
                os.close(target)
            if h.hexdigest()!=expected or self.read(fd,src)!=expected or self.read(fd,dst)!=expected:
                raise Error("Backup non coerente")
            return expected
        finally:
            os.close(source)

    def promote(self,token):
        if not isinstance(token,Promotion):
            raise Error("Token promozione mancante")
        if self.prepare_promotion()!=token:
            raise Error("Stato cambiato dopo verifica/conferma")
        c=token.contract
        with self.directory(c) as fd:
            self.assert_no_journal(fd)
            bh,bm=self.baseline(fd,c)
            ch,cm=self.pair(fd,OUT,OUT_META)
            C["verify_candidate"](c,cm,bh,ch,bm)
            if (bh,ch)!=(token.baseline_sha256,token.candidate_sha256) or self.contract()!=c:
                raise Error("Profilo o database cambiati")
            # Durability of the files precedes journal publication.
            if self.read(fd,OUT,sync=True)!=ch:
                raise Error("Candidato cambiato")
            suffix=".bak-"+secrets.token_hex(16)
            backup=BASE+suffix if bh is not None else None
            backup_meta=BASE_META+suffix if bh is not None else None
            journal={"schema":1,"kind":"promotion",**C["identity"](c),
                     "old_sha256":bh,"new_sha256":ch,"backup":backup,
                     "backup_meta":backup_meta}
            self.publish(fd,JOURNAL,journal)
            # Any exception from here leaves the journal; no automatic recovery.
            if bh is not None:
                if self.backup_copy(fd,BASE,backup)!=bh:
                    raise Error("Backup baseline non coerente")
                self.backup_copy(fd,BASE_META,backup_meta)
                if self.read(fd,backup_meta,as_json=True)!=bm:
                    raise Error("Backup metadati non coerente")
                os.fsync(fd)
            if self.contract()!=c or self.read(fd,OUT)!=ch:
                raise Error("Profilo o candidato cambiati durante promozione")
            if self.baseline(fd,c)!=(bh,bm) or self.read(fd,OUT_META,as_json=True)!=cm:
                raise Error("Stato cambiato durante promozione")
            os.replace(OUT,BASE,src_dir_fd=fd,dst_dir_fd=fd)
            os.fsync(fd)
            self.publish(fd,BASE_META,C["baseline_record"](c,ch),replace=bh is not None)
            os.unlink(OUT_META,dir_fd=fd)
            os.fsync(fd)
            if self.baseline(fd,c)[0]!=ch or self.exists(fd,OUT) or self.exists(fd,OUT_META) or self.contract()!=c:
                raise Error("Verifica finale promozione fallita")
            os.unlink(JOURNAL,dir_fd=fd)
            os.fsync(fd)
            return backup,backup_meta


class Cycle:
    def __init__(self,store,runner,confirm):
        self.store=store
        self.runner=runner
        self.confirm=confirm

    def native(self,command,c):
        rc=self.runner(command,c)
        if type(rc) is not int:
            raise Error("Codice nativo non valido")
        return rc

    @staticmethod
    def result(rc,status):
        return Outcome(0 if rc==0 else 10 if 1<=rc<=7 else 1,rc,status)

    def run(self,operation):
        if operation not in ("init","check","update","compare","promote"):
            raise Error("Operazione non supportata")
        state=self.store.state()
        c,bh,ch=state
        rc=self.native("--config-check",c)
        if rc!=0:
            return Outcome(1,rc,"config-error")
        if self.store.state()!=state:
            raise Error("Stato modificato durante config-check")
        if operation in ("init","update"):
            token=self.store.prepare_generation(operation)
            rc=self.native("--"+operation,c)
            if (operation=="init" and rc!=0) or (operation=="update" and not 0<=rc<=7):
                return Outcome(1,rc,"scanner-error")
            self.store.seal_candidate(token,rc)
            return self.result(rc,"candidate-created")
        if operation in ("check","compare"):
            if bh is None or (operation=="compare" and ch is None):
                raise Error("Database richiesti assenti")
            rc=self.native("--"+operation,c)
            if self.store.state()!=state:
                raise Error("Stato modificato durante controllo")
            return self.result(rc,"checked" if operation=="check" else "compared")
        token=self.store.prepare_promotion()
        rc=None
        if bh is not None:
            rc=self.native("--compare",c)
            if not 0<=rc<=7:
                return Outcome(1,rc,"compare-error")
            if self.store.prepare_promotion()!=token:
                raise Error("Stato cambiato durante confronto")
        if not self.confirm(token,rc):
            return Outcome(0,rc,"cancelled")
        self.store.promote(token)
        return Outcome(0,rc,"promoted")
