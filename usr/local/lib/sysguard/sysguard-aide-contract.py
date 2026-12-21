"""AIDE alternate profile contract, A4c1. Pure parsing/provenance model.
No actual database access, creation, mutation, scanner or CLI dispatch.
"""
from dataclasses import dataclass
from hashlib import sha256
import re

MANAGED="/var/lib/sysguard/aide-profiles"
LEGACY="/usr/local/etc/sysguard/aide-sysguard-v2.conf"
PROFILE_DIR=re.compile(re.escape(MANAGED)+r"/([a-z0-9][a-z0-9_-]{0,62})",re.ASCII)
SAFE_PATH=re.compile(r"/[A-Za-z0-9._/-]+",re.ASCII)
DIGEST=re.compile(r"[a-f0-9]{64}",re.ASCII)
KEYS={"database_in","database_out","database_new"}
# Intentionally small supported subset; neither a general AIDE parser
# nor a substitute for the native --config-check.
GROUP=re.compile(r"[A-Z][A-Z0-9_]*[ \t]*=[ \t]*[A-Za-z0-9_+\-]+",re.ASCII)
RULE=re.compile(r"(?:[!=])?/[^\s]+(?:[ \t]+[A-Za-z0-9_+\-]+)?",re.ASCII)


class ContractError(ValueError):
    pass


@dataclass(frozen=True)
class Contract:
    profile: str
    config_path: str
    config_sha256: str
    directory: str
    baseline: str
    candidate: str


def path_ok(path):
    return isinstance(path,str) and bool(SAFE_PATH.fullmatch(path)) and not any(
        p in ("",".","..") for p in path.split("/")[1:])


def parse_contract(config_path, raw):
    if not path_ok(config_path) or config_path==LEGACY or not config_path.endswith(".conf"):
        raise ContractError("Profilo esplicito non ammesso; usare legacy per il profilo storico")
    if not isinstance(raw,bytes) or not raw or len(raw)>65536:
        raise ContractError("Dimensione configurazione non ammessa")
    try:
        text=raw.decode("ascii")
    except UnicodeError:
        raise ContractError("Configurazione alternativa: solo ASCII in questa fase") from None
    if any(ord(c)<32 and c not in "\n\t" or ord(c)==127 for c in text):
        raise ContractError("Carattere di controllo")
    directives={}
    for number,line in enumerate(text.splitlines(),1):
        content=line.strip()
        if not content or content.startswith("#"):
            continue
        if "@@" in content or content.endswith("\\") or "#" in content:
            raise ContractError(f"Sintassi non supportata alla riga {number}")
        if re.match(r"^(database(?:_in|_out|_new)?|gzip_dbout|report_url)\b",content):
            key,sep,value=content.partition("=")
            key=key.strip()
            value=value.strip()
            if not sep or key not in KEYS|{"gzip_dbout","report_url"} or key in directives:
                raise ContractError(f"Direttiva non ammessa o duplicata alla riga {number}")
            if key in KEYS and (not value.startswith("file:") or not path_ok(value[5:])):
                raise ContractError(f"URI database non supportato alla riga {number}")
            if key=="gzip_dbout" and value not in ("yes","no"):
                raise ContractError("gzip_dbout non valido")
            if key=="report_url" and value!="stdout":
                raise ContractError("Destinazione report non supportata")
            directives[key]=value
        elif GROUP.fullmatch(content) or RULE.fullmatch(content):
            continue
        else:
            raise ContractError(f"Direttiva o regola non supportata alla riga {number}")
    if not (KEYS|{"gzip_dbout","report_url"}).issubset(directives):
        raise ContractError("Richieste direttive database, gzip_dbout e report_url esplicite")
    baseline=directives["database_in"][5:]
    candidate=directives["database_out"][5:]
    directory,name=baseline.rsplit("/",1)
    match=PROFILE_DIR.fullmatch(directory)
    if not match or name!="aide.db" or candidate!=directory+"/aide.db.out":
        raise ContractError("Database fuori dal perimetro del profilo gestito")
    if directives["database_new"]!="file:"+candidate:
        raise ContractError("database_new deve coincidere con database_out")
    if config_path==baseline or config_path==candidate:
        raise ContractError("Configurazione e database devono essere distinti")
    return Contract(match.group(1),config_path,sha256(raw).hexdigest(),directory,baseline,candidate)


def digest_ok(value):
    return isinstance(value,str) and bool(DIGEST.fullmatch(value))


def identity(c):
    return {"profile":c.profile,"config_path":c.config_path,"config_sha256":c.config_sha256,
            "baseline":c.baseline,"candidate":c.candidate}


def baseline_record(c, actual_hash):
    if not digest_ok(actual_hash):
        raise ContractError("Digest baseline non valido")
    return {"schema":1,"kind":"baseline",**identity(c),"database_sha256":actual_hash}


def candidate_record(c, operation, baseline_hash, actual_hash):
    if operation not in ("init","update") or not digest_ok(actual_hash):
        raise ContractError("Provenienza candidato non valida")
    if operation=="init" and baseline_hash is not None:
        raise ContractError("Init richiede baseline assente")
    if operation=="update" and not digest_ok(baseline_hash):
        raise ContractError("Update richiede digest baseline")
    return {"schema":1,"kind":"candidate",**identity(c),"operation":operation,
            "baseline_sha256":baseline_hash,"database_sha256":actual_hash}


def verify_baseline(c, record, actual_hash):
    expected=baseline_record(c,actual_hash)
    if not isinstance(record,dict) or type(record.get("schema")) is not int or record!=expected:
        raise ContractError("Baseline non associata al profilo/configurazione corrente")


def verify_candidate(c, record, baseline_hash, actual_hash, baseline_meta=None):
    if baseline_hash is not None:
        verify_baseline(c,baseline_meta,baseline_hash)
    elif baseline_meta is not None:
        raise ContractError("Metadati baseline orfani")
    if not isinstance(record,dict) or type(record.get("schema")) is not int:
        raise ContractError("Metadati candidato non validi")
    operation="init" if baseline_hash is None else "update"
    expected=candidate_record(c,operation,baseline_hash,actual_hash)
    if record!=expected:
        raise ContractError("Candidato non associato al profilo/baseline corrente")
