#!/usr/bin/python3
"""SYSGuard: analisi informativa della copertura letterale OVAL Debian."""
import argparse
from collections import Counter
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
from xml.parsers.expat import ExpatError

engine = runpy.run_path(str(Path(__file__).resolve().with_name("sysguard-oval.py")))
DEF = engine["DEF"]
LINUX = "http://oval.mitre.org/XMLSchema/oval-definitions-5#linux}"
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
STATUSES = ("DIRECT_OBJECT", "SOURCE_NAME_MISMATCH", "NO_DIRECT_OBJECT")


def parse_inventory(text):
    rows = []
    seen = set()
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 6 or len(fields[0]) != 3:
            raise ValueError("Riga inventario dpkg non valida.")
        status, name, arch, version, source, source_version = fields
        if status[1] != "i":
            continue
        if not all(NAME.fullmatch(x) for x in (name, arch, source)):
            raise ValueError("Nome pacchetto, architettura o sorgente non valido.")
        if not all(x and not any(c.isspace() for c in x) for x in (version, source_version)):
            raise ValueError("Versione inventario mancante o non valida.")
        if (name, arch) in seen:
            raise ValueError("Pacchetto/architettura duplicato.")
        seen.add((name, arch))
        rows.append((name, arch, version, source, source_version))
    if not rows:
        raise ValueError("Inventario dpkg vuoto.")
    return rows


def inventory():
    result = subprocess.run(
        ["/usr/bin/dpkg-query", "-W", "-f",
         "${db:Status-Abbrev}\\t${Package}\\t${Architecture}\\t${Version}\\t"
         "${source:Package}\\t${source:Version}\\n"],
        capture_output=True, text=True, timeout=60, check=True,
        env={**os.environ, "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    )
    return parse_inventory(result.stdout)


def index_feed(path):
    """Nome letterale -> conteggi per classe (definizioni con criterio diretto)."""
    root = DEF + "oval_definitions"
    de = (root, DEF + "definitions", DEF + "definition")
    te = (root, DEF + "tests", LINUX + "dpkginfo_test")
    ob = (root, DEF + "objects", LINUX + "dpkginfo_object")
    name_path = ob + (LINUX + "name",)
    definitions, tests, objects = {}, {}, {}
    did = tid = oid = None
    object_names = []
    name_text = ""
    simple = True
    indirect = 0

    def start(stack, attrs):
        nonlocal did, tid, oid, object_names, name_text, simple, indirect
        if stack == de:
            did = attrs["id"]
            if did in definitions:
                raise ValueError("Definizione duplicata.")
            definitions[did] = (attrs["class"], set())
        elif stack[:3] == de and stack[-1] == DEF + "criterion":
            ref = attrs.get("test_ref")
            if ref:
                definitions[did][1].add(ref)
        elif stack[:3] == de and stack[-1] == DEF + "extend_definition":
            indirect += 1
        elif stack == te:
            tid = attrs["id"]
            if tid in tests:
                raise ValueError("Test dpkg duplicato.")
            tests[tid] = []
        elif stack == te + (LINUX+"object",):
            tests[tid].append(attrs.get("object_ref"))
        elif stack == ob:
            oid = attrs["id"]
            if oid in objects:
                raise ValueError("Oggetto dpkg duplicato.")
            object_names = []
            simple = True
        elif stack[:3] == ob and len(stack) > 3:
            if stack == name_path:
                name_text = ""
                if (attrs.get("operation", "equals") != "equals"
                    or attrs.get("var_ref") is not None
                    or attrs.get("datatype", "string") != "string"
                    or attrs.get("http://www.w3.org/2001/XMLSchema-instance}nil") in {"true", "1"}):
                    simple = False
            else:
                simple = False

    def chars(stack, value):
        nonlocal name_text
        if stack == name_path:
            name_text += value
            if len(name_text) > 4096:
                raise ValueError("Selettore dpkg troppo lungo.")

    def end(stack):
        if stack == name_path:
            object_names.append(name_text)
        elif stack == ob:
            objects[oid] = (object_names[0] if simple and len(object_names) == 1
                            and NAME.fullmatch(object_names[0]) else None)

    engine["stream_xml"](path, engine["MAX_XML"], start, end, chars)
    if not definitions or not tests or not objects:
        raise ValueError("Feed privo di definizioni, test o oggetti dpkg.")
    index = {}
    unresolved_tests = set()
    for ident, (cls, refs) in definitions.items():
        names = set()
        for ref in refs:
            if ref not in tests:
                continue
            objrefs = tests[ref]
            if len(objrefs) != 1 or objects.get(objrefs[0]) is None:
                unresolved_tests.add(ref)
                continue
            names.add(objects[objrefs[0]])
        for name in names:
            index.setdefault(name, Counter())[cls] += 1
    if not index:
        raise ValueError("Nessuna associazione letterale diretta risolta.")
    return index, {
        "definitions": len(definitions),
        "dpkg_objects": len(objects),
        "unresolved_objects": sum(x is None for x in objects.values()),
        "unresolved_tests": len(unresolved_tests),
        "indirect_refs": indirect,
    }


def coverage(rows, index):
    result = []
    for name, arch, version, source, source_version in rows:
        direct = sum(index.get(name, {}).values())
        src = sum(index.get(source, {}).values())
        status = ("DIRECT_OBJECT" if direct else
                  "SOURCE_NAME_MISMATCH" if src else "NO_DIRECT_OBJECT")
        result.append((name, arch, version, source, source_version, status, direct, src))
    return result


def alias_status(rows):
    by_name = {}
    for row in rows:
        by_name.setdefault(row[0], []).append(row)
    result = {}
    for name, arch, version, source, sv, status, direct, src in rows:
        if status != "SOURCE_NAME_MISMATCH":
            continue
        aliases = by_name.get(source, [])
        if not aliases:
            value = "ALIAS_ABSENT"
        elif any(a[3] == source and a[4] == sv for a in aliases):
            value = "ALIAS_SAME_SOURCE_VERSION"
        else:
            value = "ALIAS_PRESENT_DIFFERENT_SOURCE_OR_VERSION"
        result[(name, arch)] = value
    return result


def display(rows, meta, sources):
    counts = Counter(row[5] for row in rows)
    print("COPERTURA LETTERALE DIRETTA OVAL")
    print(f"Definizioni feed: {meta['definitions']}")
    print(f"Oggetti dpkg: {meta['dpkg_objects']}")
    print(f"Oggetti dpkg non risolti: {meta['unresolved_objects']}")
    print(f"Test dpkg collegati non risolti: {meta['unresolved_tests']}")
    print(f"Riferimenti indiretti non analizzati: {meta['indirect_refs']}")
    print(f"Istanze pacchetto/architettura installate: {len(rows)}")
    for status in STATUSES:
        print(f"  {status}: {counts[status]}")
    aliases = alias_status(rows)
    print("  Dettaglio SOURCE_NAME_MISMATCH:")
    alias_counts = Counter(aliases.values())
    for status in ("ALIAS_ABSENT", "ALIAS_SAME_SOURCE_VERSION",
                   "ALIAS_PRESENT_DIFFERENT_SOURCE_OR_VERSION"):
        print(f"    {status}: {alias_counts[status]}")
    for source in sorted(set(sources)):
        selected = sorted(row for row in rows if row[3] == source)
        print(f"\nSorgente: {source} | Istanze installate: {len(selected)}")
        for name, arch, version, _, sv, status, direct, src in selected:
            print(f"  {name}:{arch} | {version} | sorgente={sv}")
            print(f"    {status} | definizioni binario={direct} sorgente={src}")
            if (name, arch) in aliases:
                print(f"    Alias: {aliases[(name, arch)]}")
    print("\nNota: associazioni letterali, non esiti di vulnerabilita.")
    print("Non vengono valutati versioni, logica dei criteri, applicabilita o riferimenti indiretti.")
    print("Un alias con stessa versione del sorgente non dimostra copertura effettiva.")
    print("Nessun pacchetto e nessuna segnalazione vengono esclusi.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", default=[], help="Mostra dettaglio di un sorgente (ripetibile)")
    parser.add_argument("--max-feed-age-hours", type=int, default=engine["DEFAULT_MAX_AGE"])
    args = parser.parse_args()
    if not 1 <= args.max_feed_age_hours <= 720:
        parser.error("eta feed fuori intervallo 1-720 ore")
    if any(not NAME.fullmatch(x) for x in args.source):
        parser.error("nome sorgente non valido")
    try:
        suite = engine["local_suite"]()
        if suite not in engine["DEBIAN_RELEASES"]:
            raise ValueError("Diagnostica sperimentale limitata a Debian 12/13.")
        rows = inventory()
        with tempfile.TemporaryDirectory(prefix="sysguard-coverage-") as directory:
            root = Path(directory)
            print(f"Feed: {engine['feed_url'](suite)}", flush=True)
            metadata = engine["fetch"](suite, root/"feed.bz2")
            engine["decompress"](root/"feed.bz2", root/"feed.xml")
            timestamps = []
            engine["definitions"](root/"feed.xml", suite, feed_info=timestamps)
            engine["report_freshness"](timestamps, args.max_feed_age_hours, metadata)
            index, meta = index_feed(root/"feed.xml")
            display(coverage(rows, index), meta, args.source)
        return 0
    except KeyboardInterrupt:
        return 130
    except (engine["OvalError"], OSError, ValueError, KeyError, EOFError,
            ExpatError, subprocess.SubprocessError) as exc:
        print(f"[ERROR] Copertura OVAL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
