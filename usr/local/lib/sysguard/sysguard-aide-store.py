"""Private AIDE profile store, A4c2. Internal API; no scanner or promotion.
Root and owner parameters are injection points for isolated tests only.
"""
import contextlib
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import stat

HERE=Path(__file__).parent
C=runpy.run_path(str(HERE/"sysguard-aide-contract.py"))
P=runpy.run_path(str(HERE/"sysguard-config-preflight.py"))
Error=C["ContractError"]
BASE="aide.db"
OUT="aide.db.out"
BASE_META="aide.db.json"
OUT_META="aide.db.out.json"
MAX_META=65536
JOURNAL=".promotion.json"


@dataclass(frozen=True)
class Generation:
    contract: object
    operation: str
    baseline_sha256: str | None


def strict_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise Error("Chiave JSON duplicata")
        result[key]=value
    return result


class Store:
    def __init__(self,config_path,*,root="/",owner=0):
        self.config_path=config_path
        self.root=root
        self.owner=owner

    def contract(self):
        raw=P["read_checked"](self.config_path,root=self.root,owner=self.owner,contents=True)
        return C["parse_contract"](self.config_path,raw.encode("utf-8"))

    @contextlib.contextmanager
    def directory(self,c):
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        fd=os.open(self.root,flags)
        try:
            P["check_meta"](os.fstat(fd),self.owner,True)
            path=""
            for part in c.directory.split("/")[1:]:
                path+="/"+part
                child=os.open(part,flags,dir_fd=fd)
                try:
                    st=os.fstat(child)
                    P["check_meta"](st,self.owner,True)
                    if path in (C["MANAGED"],c.directory) and stat.S_IMODE(st.st_mode)!=0o700:
                        raise Error("Directory privata AIDE: richiesto modo 0700")
                except BaseException:
                    os.close(child)
                    raise
                os.close(fd)
                fd=child
            yield fd
        finally:
            os.close(fd)

    def exists(self,fd,name):
        try:
            os.stat(name,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def private(self,st):
        P["check_meta"](st,self.owner,False)
        if stat.S_IMODE(st.st_mode)!=0o600 or st.st_size==0:
            raise Error("File AIDE privato: richiesto 0600 e non vuoto")

    def read(self,fd,name,*,as_json=False,sync=False):
        before=os.stat(name,dir_fd=fd,follow_symlinks=False)
        self.private(before)
        f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
        try:
            opened=os.fstat(f)
            self.private(opened)
            if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):
                raise Error("File sostituito durante apertura")
            if as_json and opened.st_size>MAX_META:
                raise Error("Record troppo grande")
            digest=hashlib.sha256()
            buf=bytearray()
            while True:
                block=os.read(f,65536)
                if not block: break
                if as_json:
                    buf.extend(block)
                    if len(buf)>MAX_META: raise Error("Record troppo grande")
                else:
                    digest.update(block)
            if sync: os.fsync(f)
            after=os.fstat(f)
            self.private(after)
            sig=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
            if sig(opened)!=sig(after) or sig(after)!=sig(os.stat(name,dir_fd=fd,follow_symlinks=False)):
                raise Error("File modificato durante lettura")
            if as_json:
                try:
                    return json.loads(buf.decode("utf-8"),object_pairs_hook=strict_object)
                except (UnicodeError,ValueError,RecursionError) as exc:
                    raise Error("Record JSON non valido") from exc
            return digest.hexdigest()
        finally:
            os.close(f)

    def pair(self,fd,data,meta):
        has_data=self.exists(fd,data)
        has_meta=self.exists(fd,meta)
        if has_data!=has_meta:
            raise Error("Database o metadati orfani: intervento esplicito richiesto")
        if not has_data:
            return None,None
        return self.read(fd,data),self.read(fd,meta,as_json=True)

    def baseline(self,fd,c):
        digest,record=self.pair(fd,BASE,BASE_META)
        if digest is not None:
            C["verify_baseline"](c,record,digest)
        return digest,record

    def assert_no_journal(self,fd):
        if self.exists(fd,JOURNAL):
            raise Error("Promozione interrotta: journal presente; recupero esplicito richiesto")

    def state(self):
        c=self.contract()
        with self.directory(c) as fd:
            self.assert_no_journal(fd)
            bh,bm=self.baseline(fd,c)
            ch,cm=self.pair(fd,OUT,OUT_META)
            if ch is not None:
                C["verify_candidate"](c,cm,bh,ch,bm)
            if self.contract()!=c:
                raise Error("Configurazione modificata durante verifica")
            return c,bh,ch

    def prepare_generation(self,operation):
        c,bh,ch=self.state()
        if operation not in ("init","update") or ch is not None:
            raise Error("Generazione non ammessa o candidato esistente")
        if (operation=="init")!=(bh is None):
            raise Error("Stato baseline incompatibile con operazione")
        return Generation(c,operation,bh)

    def publish(self,fd,name,record,*,replace=False):
        """Install record without replacing an existing entry.
        A crash may leave an orphan temporary or hardlink; fail closed.
        """
        if name not in (BASE_META,OUT_META,JOURNAL):
            raise Error("Nome record non ammesso")
        if replace and (name!=BASE_META or not self.exists(fd,JOURNAL) or not self.exists(fd,BASE_META)):
            raise Error("Sostituzione record non ammessa fuori promozione")
        if not replace and self.exists(fd,name):
            raise Error("Record esistente: sovrascrittura vietata")
        temp=".record-"+secrets.token_hex(16)+".tmp"
        f=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=fd)
        try:
            os.fchmod(f,0o600)
            data=(json.dumps(record,sort_keys=True,separators=(",",":"))+"\n").encode()
            view=memoryview(data)
            while view:
                n=os.write(f,view)
                if n<=0: raise Error("Scrittura incompleta")
                view=view[n:]
            os.fsync(f)
            os.close(f)
            f=None
            if replace:
                os.replace(temp,name,src_dir_fd=fd,dst_dir_fd=fd)
            else:
                os.link(temp,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                os.unlink(temp,dir_fd=fd)
            os.fsync(fd)
        finally:
            if f is not None: os.close(f)
            try: os.unlink(temp,dir_fd=fd)
            except FileNotFoundError: pass

    def seal_candidate(self,token,native_rc):
        """Internal future orchestrator calls only immediately after its scanner.
        No adoption command. No process/interprocess lock in this layer.
        """
        if not isinstance(token,Generation):
            raise Error("Token generazione mancante")
        if (type(native_rc) is not int or
            token.operation not in ("init","update") or
            (token.operation=="init" and native_rc!=0) or
            (token.operation=="update" and not 0<=native_rc<=7)):
            raise Error("Esito scanner incompatibile con generazione")
        c=self.contract()
        if token.contract!=c:
            raise Error("Profilo modificato dopo preparazione")
        with self.directory(c) as fd:
            self.assert_no_journal(fd)
            bh,bm=self.baseline(fd,c)
            if bh!=token.baseline_sha256:
                raise Error("Baseline modificata dopo preparazione")
            if self.exists(fd,OUT_META):
                raise Error("Record candidato gia presente")
            ch=self.read(fd,OUT,sync=True)
            record=C["candidate_record"](c,token.operation,bh,ch)
            if self.contract()!=c:
                raise Error("Profilo modificato durante attestazione")
            self.publish(fd,OUT_META,record)
            return ch
