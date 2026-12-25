#!/usr/bin/python3
"""SYSGuard: correlazione informativa per CVE di due esiti Debian completati."""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re
import stat
import sys

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
TEMP = re.compile(r"TEMP-[0-9]{7,}-[0-9A-F]{6}")
FINDING = re.compile(rf"({CVE.pattern}|{TEMP.pattern})\s+([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?)\s+\(fixed(?:,\s*obsolete)?\)")
REF = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|USN-[0-9]+-[0-9]+|DSA-[0-9]+-[0-9]+|DLA-[0-9]+-[0-9]+)")
DEF_ID = re.compile(r"oval:org\.debian:def:[0-9]+")
CLASSES = ("patch", "vulnerability")
STATES = ("true", "false", "not applicable", "error", "unknown", "not evaluated")
MAX_FILE = 128 * 1024**2
MAX_LINE = 1024**2


def lines(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_size > MAX_FILE:
            raise ValueError(f"Input non regolare o troppo grande: {path}")
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            fd = None
            total = 0
            while True:
                line = f.readline(MAX_LINE + 1)
                if not line:
                    break
                total += len(line.encode("utf-8"))
                if len(line) > MAX_LINE or total > MAX_FILE:
                    raise ValueError("Limite dimensione input superato.")
                yield line.rstrip("\n")
    finally:
        if fd is not None:
            os.close(fd)


def debsecan(raw, report, rc):
    if rc not in (0, 10):
        raise ValueError("Esito classificatore debsecan non valido.")
    counts = {}
    patterns = {
        "total": r"^Segnalazioni complessive:\s+([0-9]+)$",
        "cves": r"^CVE univoche:\s+([0-9]+)$",
        "temp_ids": r"^TEMP univoci:\s+([0-9]+)$",
        "temp_rows": r"^Segnalazioni TEMP:\s+([0-9]+)$",
        "packages": r"^Pacchetti coinvolti:\s+([0-9]+)$",
        "report": r"^  REPORT:\s+([0-9]+)$",
        "review": r"^  REVIEW:\s+([0-9]+)$",
        "ignore": r"^  IGNORE:\s+([0-9]+)$",
    }
    labels = {"total":"Segnalazioni complessive:", "cves":"CVE univoche:",
              "temp_ids":"TEMP univoci:", "temp_rows":"Segnalazioni TEMP:", "packages":"Pacchetti coinvolti:", "report":"REPORT:",
              "review":"REVIEW:", "ignore":"IGNORE:"}
    # Non confondere i contatori CVE dei gruppi con quelli globali.
    for line in report:
        if line.startswith("[ERROR]"):
            raise ValueError("Riepilogo debsecan contiene un errore.")
        for key, pattern in patterns.items():
            found = re.fullmatch(pattern, line)
            if found:
                if key in counts:
                    raise ValueError("Contatore debsecan duplicato: "+key)
                counts[key] = int(found[1])
            elif ((key in {"total","cves","temp_ids","temp_rows","packages"} and line.startswith(labels[key]))
                  or (key in {"report","review","ignore"} and line.lstrip().startswith(labels[key]))):
                raise ValueError("Contatore debsecan malformato: "+key)
    # Compatibilita con riepiloghi storici: contatore TEMP assente
    # consentito esclusivamente se non esistono record TEMP nell'input.
    if not (set(patterns) - {"temp_ids","temp_rows"}) <= set(counts):
        raise ValueError("Riepilogo debsecan incompleto.")
    found = defaultdict(Counter)
    temp_ids = set()
    temp_rows = 0
    total = 0
    packages = set()
    for line in raw:
        if not line.strip():
            continue
        match = FINDING.fullmatch(line.strip())
        if not match:
            raise ValueError("Riga debsecan --only-fixed non valida.")
        identifier, pkg = match.groups()
        if TEMP.fullmatch(identifier):
            temp_ids.add(identifier)
            temp_rows += 1
        else:
            found[identifier][pkg] += 1
        packages.add(pkg)
        total += 1
    if (total, len(found), len(packages)) != (counts["total"],counts["cves"],counts["packages"]):
        raise ValueError("Dati grezzi e riepilogo debsecan non corrispondenti.")
    if (temp_ids and "temp_ids" not in counts) or counts.get("temp_ids", 0) != len(temp_ids):
        raise ValueError("Contatore TEMP debsecan incoerente o assente.")
    if "temp_rows" in counts and counts["temp_rows"] != temp_rows:
        raise ValueError("Contatore segnalazioni TEMP incoerente.")
    if counts["review"] < temp_rows:
        raise ValueError("Segnalazioni TEMP non contabilizzate in REVIEW.")
    counts["temp_ids"] = len(temp_ids)
    counts["temp_rows"] = temp_rows
    if counts["ignore"] or counts["report"] + counts["review"] != total:
        raise ValueError("Classificazione debsecan incoerente o con IGNORE.")
    if rc != (10 if total else 0):
        raise ValueError("Codice debsecan incoerente.")
    return found, counts


def unique_keys(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Chiave JSON duplicata.")
        result[key] = value
    return result


def oval_details(records, log, rc):
    if rc not in (0, 10, 11, 12):
        raise ValueError("Esito OVAL non valido.")
    groups = {}
    active = None
    feed_count = None
    feed_policy = None
    for line in log:
        if line.startswith("[ERROR]"):
            raise ValueError("Log OVAL contiene un errore.")
        if line.startswith("Attendibilita temporale feed:"):
            policy = re.fullmatch(r"Attendibilita temporale feed: (STRICT|DEBIAN_COMPAT)",line)
            if policy is None or feed_policy is not None:
                raise ValueError("Marcatore attendibilita OVAL non valido o duplicato.")
            feed_policy = policy[1]
        f = re.fullmatch(r"Definizioni feed: ([0-9]+)",line)
        g = re.fullmatch(r"Definizioni (patch|vulnerability): ([0-9]+)",line)
        n = re.fullmatch(r"  (true|false|not applicable|error|unknown|not evaluated|Dettagli strutturati registrati): ([0-9]+)",line)
        if f:
            if feed_count is not None:
                raise ValueError("Contatore feed duplicato.")
            feed_count = int(f[1])
        elif g:
            active = g[1]
            if active in groups:
                raise ValueError("Classe OVAL duplicata.")
            groups[active] = {"total":int(g[2])}
        elif n:
            if active is None or n[1] in groups[active]:
                raise ValueError("Contatore OVAL senza classe o duplicato.")
            groups[active][n[1]] = int(n[2])
        elif (line.startswith(("Definizioni feed:", "Definizioni patch:", "Definizioni vulnerability:"))
              or any(line.lstrip().startswith(name+":") for name in (*STATES, "Dettagli strutturati registrati"))):
            raise ValueError("Contatore OVAL malformato.")
    if set(groups) != set(CLASSES) or feed_count is None:
        raise ValueError("Riepilogo OVAL Debian incompleto.")
    for g in groups.values():
        if set(g) != set(STATES) | {"total","Dettagli strutturati registrati"}:
            raise ValueError("Contatori stato OVAL incompleti.")
        if (sum(g[s] for s in STATES) != g["total"] or
            not (g["true"] + g["false"]) or
            any(g[s] for s in ("error","unknown","not evaluated")) or
            g["Dettagli strutturati registrati"] != g["true"]):
            raise ValueError("Valutazione OVAL incompleta o contatori incoerenti.")
    if sum(g["total"] for g in groups.values()) != feed_count:
        raise ValueError("Numero definizioni OVAL diverso dal feed.")
    found = defaultdict(set)
    unreferenced = []
    ids = set()
    counts = Counter()
    for line in records:
        if not line:
            raise ValueError("Riga JSONL vuota.")
        r = json.loads(line, object_pairs_hook=unique_keys)
        if not isinstance(r, dict) or set(r) != {"definition_id","class","state","references"}:
            raise ValueError("Struttura record OVAL non valida.")
        ident, cls, refs = r["definition_id"], r["class"], r["references"]
        if (not isinstance(ident,str) or not DEF_ID.fullmatch(ident) or ident in ids
            or not isinstance(cls,str) or cls not in CLASSES or r["state"] != "true"):
            raise ValueError("Identificativo, classe o esito OVAL non valido/duplicato.")
        if (not isinstance(refs,list) or any(not isinstance(x,str) or not REF.fullmatch(x) for x in refs)
            or len(refs) != len(set(refs))):
            raise ValueError("Riferimenti OVAL non validi o duplicati.")
        ids.add(ident)
        counts[cls] += 1
        cves = [x for x in refs if CVE.fullmatch(x)]
        for cve in cves:
            found[cve].add((ident,cls))
        if not cves:
            unreferenced.append((ident,cls,tuple(refs)))
    if any(counts[cls] != groups[cls]["true"] for cls in CLASSES):
        raise ValueError("JSONL OVAL incompleto o eccedente.")
    if (feed_policy == "DEBIAN_COMPAT") != (rc in (11,12)):
        raise ValueError("Codice OVAL incoerente con attendibilita feed.")
    # Legacy logs without marker remain accepted only for strict codes 0/10.
    if (rc in (10,12)) != bool(ids):
        raise ValueError("Codice OVAL incoerente con definizioni positive.")
    return found, unreferenced, counts


def compare(db, ov):
    return set(db)&set(ov), set(db)-set(ov), set(ov)-set(db)


def display(db, counts, ov, unreferenced, oval_counts, show_all=False):
    common, db_only, ov_only = compare(db,ov)
    print("CORRELAZIONE INFORMATIVA CVE DEBSECAN / OVAL")
    print("="*65)
    print(f"Segnalazioni grezze debsecan --only-fixed: {counts['total']}")
    print(f"CVE univoche debsecan: {len(db)}")
    print(f"TEMP univoci debsecan: {counts.get('temp_ids', 0)}")
    print(f"Segnalazioni TEMP debsecan: {counts.get('temp_rows', 0)}")
    print(f"Definizioni positive OVAL: {sum(oval_counts.values())}")
    print(f"CVE univoche OVAL: {len(ov)}")
    print(f"CVE comuni: {len(common)}")
    print(f"CVE solo debsecan: {len(db_only)}")
    print(f"CVE solo OVAL: {len(ov_only)}")
    print(f"CVE univoche complessive: {len(set(db)|set(ov))}")
    print(f"Definizioni OVAL positive senza riferimento CVE: {len(unreferenced)}")
    print("="*65)
    for category, selection in (("CVE_COMUNE",common),("OVAL_ONLY",ov_only),("DEBSECAN_ONLY",db_only if show_all else set())):
        for cve in sorted(selection):
            print(f"{category} | {cve}")
            if cve in db:
                print("  debsecan: " + ", ".join(sorted(db[cve])))
            for ident, cls in sorted(ov.get(cve,())):
                print(f"  OVAL: {ident} ({cls})")
    for ident, cls, refs in sorted(unreferenced):
        print(f"OVAL_NO_CVE_REFERENCE | {ident} ({cls}) | {' '.join(refs)}")
    if not show_all:
        print("Dettagli esclusivi debsecan su richiesta: --show-all.")
    if counts.get("temp_ids", 0):
        print("TEMP: evidenze Debian da revisionare, non correlabili per CVE; dettagli nel log grezzo debsecan.")
    print("Confronto per CVE, non per pacchetto/versione; nessuna esclusione.")
    print("Assenza nell'altro motore non equivale a falso positivo o a sistema sicuro.")
    print("Confronto di snapshot: contemporaneita e origine degli input non certificate.")
    return 10 if db or ov or unreferenced or counts.get("temp_ids", 0) else 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--debsecan", type=Path, required=True)
    p.add_argument("--debsecan-report", type=Path, required=True)
    p.add_argument("--debsecan-exit", type=int, required=True)
    p.add_argument("--oval-jsonl", type=Path, required=True)
    p.add_argument("--oval-log", type=Path, required=True)
    p.add_argument("--oval-exit", type=int, required=True)
    p.add_argument("--show-all", action="store_true")
    args = p.parse_args()
    try:
        db, counts = debsecan(lines(args.debsecan),lines(args.debsecan_report),args.debsecan_exit)
        ov, no_ref, oval_counts = oval_details(lines(args.oval_jsonl),lines(args.oval_log),args.oval_exit)
        if args.oval_exit in (11,12):
            print("[WARNING] Correlazione informativa con feed OVAL accettato in compatibilita temporale Debian.")
        return display(db,counts,ov,no_ref,oval_counts,args.show_all)
    except KeyboardInterrupt:
        return 130
    except (ValueError,OSError,UnicodeError) as exc:
        print(f"[ERROR] Correlazione: {exc}",file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
