#!/usr/bin/python3
"""SYSGuard OVAL/USN: backend sperimentale Debian 12/13 e Ubuntu 22.04/24.04/26.04 LTS."""
import argparse
import bz2
from collections import Counter
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
import json
import hashlib
from email.utils import parsedate_to_datetime
import stat
import os
from pathlib import Path
import re
import runpy
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from xml.parsers import expat

HOST = "security-metadata.canonical.com"
RELEASES = {"jammy", "noble", "resolute"}
DEBIAN_RELEASES = {"bookworm": "Debian GNU/Linux 12", "trixie": "Debian GNU/Linux 13"}
OSCAP = "/usr/bin/oscap"
DEF = "http://oval.mitre.org/XMLSchema/oval-definitions-5}"
RES = "http://oval.mitre.org/XMLSchema/oval-results-5}"
COMMON = "http://oval.mitre.org/XMLSchema/oval-common-5}"
DEFAULT_MAX_AGE = 168
MAX_COMPRESSED = 128 * 1024**2
MAX_XML = 1024 * 1024**2
MAX_RESULTS = 1024 * 1024**2
BLOCK = 128 * 1024
STATES = {"true", "false", "error", "unknown", "not evaluated", "not applicable"}


class OvalError(Exception):
    pass


def feed_url(suite):
    if suite in DEBIAN_RELEASES:
        return f"https://www.debian.org/security/oval/oval-definitions-{suite}.xml.bz2"
    if suite not in RELEASES:
        raise OvalError("Suite non consentita.")
    return f"https://{HOST}/oval/com.ubuntu.{suite}.usn.oval.xml.bz2"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise OvalError("Redirect del feed OVAL rifiutato.")


def fetch(suite, destination):
    url = feed_url(suite)
    opener = urllib.request.build_opener(
        NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context())
    )
    started = time.monotonic()
    size = 0
    digest = hashlib.sha256()
    metadata = {}
    with opener.open(url, timeout=30) as response, destination.open("xb") as out:
        if response.geturl() != url or response.status != 200:
            raise OvalError("Risposta HTTP feed non valida.")
        for header in ("Date", "Last-Modified", "Age", "ETag", "Content-Length"):
            values = response.headers.get_all(header, [])
            if len(values) == 1 and len(values[0]) <= 256:
                metadata[header] = values[0]
            elif values:
                metadata[header] = None
        while True:
            if time.monotonic() - started > 300:
                raise OvalError("Tempo massimo download superato.")
            data = response.read(BLOCK)
            if not data:
                break
            size += len(data)
            if size > MAX_COMPRESSED:
                raise OvalError("Feed compresso troppo grande.")
            out.write(data)
            digest.update(data)
    if not size:
        raise OvalError("Feed vuoto.")
    metadata["url"] = url
    metadata["bytes"] = size
    metadata["sha256"] = digest.hexdigest()
    return metadata


def decompress(source, destination, limit=MAX_XML):
    size = 0
    with bz2.open(source, "rb") as inp, destination.open("xb") as out:
        while True:
            data = inp.read(BLOCK)
            if not data:
                break
            size += len(data)
            if size > limit:
                raise OvalError("XML decompresso troppo grande.")
            out.write(data)
    if not size:
        raise OvalError("XML decompresso vuoto.")


def stream_xml(path, limit, handler, on_end=None, on_text=None):
    if not path.is_file() or path.stat().st_size > limit:
        raise OvalError("XML mancante o oltre il limite.")
    parser = expat.ParserCreate(namespace_separator="}")
    stack = []

    def start(name, attrs):
        stack.append(name)
        if len(stack) > 256:
            raise OvalError("XML troppo annidato.")
        handler(tuple(stack), attrs)

    def end(name):
        if on_end is not None:
            on_end(tuple(stack))
        stack.pop()

    def characters(value):
        if on_text is not None:
            on_text(tuple(stack), value)

    def reject_doctype(*_):
        raise OvalError("Dichiarazioni DTD/entita XML non consentite.")

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = characters
    parser.StartDoctypeDeclHandler = reject_doctype
    parser.EntityDeclHandler = reject_doctype
    parser.ExternalEntityRefHandler = reject_doctype
    size = 0
    with path.open("rb") as source:
        while True:
            data = source.read(BLOCK)
            size += len(data)
            if size > limit:
                raise OvalError("XML oltre il limite.")
            parser.Parse(data, not data)
            if not data:
                break


def definitions(path, suite, refs=None, feed_info=None):
    feed_url(suite)
    debian = suite in DEBIAN_RELEASES
    allowed = {"patch", "vulnerability"} if debian else {"patch", "inventory"}
    found = {}
    sections = 0
    prefix = "oval:org.debian:def:" if debian else f"oval:com.ubuntu.{suite}:def:"
    root = DEF + "oval_definitions"
    group = (root, DEF + "definitions")
    entry = group + (DEF + "definition",)
    platform_path = entry + (DEF + "metadata", DEF + "affected", DEF + "platform")
    ref_path = entry + (DEF + "metadata", DEF + "reference")
    current = None
    platforms = []
    platform_text = ""
    timestamp_path = (root, DEF + "generator", COMMON + "timestamp")
    timestamp_text = ""

    def visit(stack, attrs):
        nonlocal sections, current, platforms, platform_text, timestamp_text
        if len(stack) == 1 and stack != (root,):
            raise OvalError("Documento OVAL Definitions non valido.")
        if stack == group:
            sections += 1
        if stack == entry:
            ident = attrs.get("id", "")
            cls = attrs.get("class", "")
            version = attrs.get("version", "")
            if not re.fullmatch(r"oval:[A-Za-z0-9_.-]+:def:[0-9]+", ident) or ident in found:
                raise OvalError("Identificativo definizione non valido o duplicato.")
            if cls not in allowed or not re.fullmatch(r"[1-9][0-9]*", version):
                raise OvalError("Classe o versione definizione non valida per il profilo.")
            if (debian or cls == "patch") and not ident.startswith(prefix):
                raise OvalError("Definizione non pertinente alla suite.")
            found[ident] = (version, cls)
            current = ident
            platforms = []
        if stack == timestamp_path and feed_info is not None:
            timestamp_text = ""
        if stack == platform_path:
            platform_text = ""
        if stack == ref_path and refs is not None and current is not None:
            value = attrs.get("ref_id", "")
            if re.fullmatch(r"(?:CVE-[0-9]{4}-[0-9]{4,}|USN-[0-9]+-[0-9]+|DSA-[0-9]+-[0-9]+|DLA-[0-9]+-[0-9]+)", value):
                refs.setdefault(current, set()).add(value)

    def characters(stack, value):
        nonlocal platform_text, timestamp_text
        if stack == timestamp_path and feed_info is not None:
            timestamp_text += value
            if len(timestamp_text) > 128:
                raise OvalError("Timestamp feed troppo lungo.")
        if debian and stack == platform_path:
            platform_text += value
            if len(platform_text) > 1024:
                raise OvalError("Metadato piattaforma troppo lungo.")

    def end(stack):
        nonlocal current
        if stack == timestamp_path and feed_info is not None:
            feed_info.append(timestamp_text.strip())
        if debian and stack == platform_path:
            platforms.append(platform_text.strip())
        if stack == entry:
            if debian and (not platforms or set(platforms) != {DEBIAN_RELEASES[suite]}):
                raise OvalError(f"Metadato piattaforma assente o non pertinente: {current}")
            current = None

    stream_xml(path, MAX_XML, visit, end, characters)
    classes = {v[1] for v in found.values()}
    if sections != 1 or classes != allowed:
        raise OvalError("Feed privo delle classi obbligatorie del profilo.")
    return found


def parse_feed_timestamp(timestamps):
    if len(timestamps) != 1:
        raise OvalError("Timestamp feed assente o duplicato.")
    value = timestamps[0]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})?", value):
        raise OvalError("Timestamp feed non valido.")
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise OvalError("Timestamp feed non valido.") from exc
    assumed_utc = stamp.tzinfo is None
    if assumed_utc:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp, assumed_utc


def validate_freshness(timestamps, max_age_hours=DEFAULT_MAX_AGE, now=None):
    if not 1 <= max_age_hours <= 720:
        raise OvalError("Limite eta feed fuori intervallo.")
    stamp, assumed_utc = parse_feed_timestamp(timestamps)
    now = now if now is not None else datetime.now(timezone.utc)
    age = now - stamp
    if age < -timedelta(hours=2):
        raise OvalError("Timestamp feed nel futuro oltre la tolleranza.")
    if age > timedelta(hours=max_age_hours):
        raise OvalError(f"Feed scaduto: eta superiore a {max_age_hours} ore.")
    return stamp, age, assumed_utc


def http_timestamp(value):
    # Solo diagnostica: le intestazioni non sostituiscono il timestamp XML.
    if not isinstance(value, str) or len(value) > 256 or not value.isascii():
        return None
    if not re.fullmatch(r"[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT", value):
        return None
    try:
        stamp = parsedate_to_datetime(value)
        if stamp.tzinfo is None or stamp.utcoffset() != timedelta(0):
            return None
        return stamp
    except (ValueError, TypeError, OverflowError):
        return None


def debian_time_compat(suite, stamp, max_age_hours, metadata, now):
    """Narrow, opt-in exception for observed Debian -04:00 metadata anomaly."""
    if suite not in DEBIAN_RELEASES or stamp.utcoffset() != -timedelta(hours=4):
        raise OvalError("Compatibilita temporale: profilo o offset non ammesso.")
    if not metadata or metadata.get("url") != feed_url(suite):
        raise OvalError("Compatibilita temporale: origine download non verificabile.")
    server = http_timestamp(metadata.get("Date"))
    modified = http_timestamp(metadata.get("Last-Modified"))
    length = metadata.get("Content-Length")
    size = metadata.get("bytes")
    digest = metadata.get("sha256")
    if (server is None or modified is None or not isinstance(length, str)
            or not re.fullmatch(r"[1-9][0-9]{0,9}", length)
            or type(size) is not int or int(length) != size or not 0 < size <= MAX_COMPRESSED
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise OvalError("Compatibilita temporale: metadati download incompleti o incoerenti.")
    if abs(server-now) > timedelta(minutes=5) or modified > server or modified > now:
        raise OvalError("Compatibilita temporale: orologio HTTP o pubblicazione incoerenti.")
    # Non convertire il fuso: ipotesi esplicita sul valore testuale, solo in questa eccezione.
    candidate = stamp.replace(tzinfo=timezone.utc)
    if not timedelta(0) <= modified-candidate <= timedelta(minutes=10):
        raise OvalError("Compatibilita temporale: timestamp reinterpretato non compatibile con Last-Modified.")
    if not timedelta(0) <= now-candidate <= timedelta(hours=max_age_hours):
        raise OvalError("Compatibilita temporale: eta ipotetica del feed non valida.")
    return candidate


def report_freshness(timestamps, max_age_hours=DEFAULT_MAX_AGE, metadata=None, now=None,
                     suite=None, allow_debian_time_compat=False):
    now = now if now is not None else datetime.now(timezone.utc)
    print(f"Orologio sistema UTC: {now.astimezone(timezone.utc).isoformat()}")
    if metadata is not None:
        for header in ("Date", "Last-Modified", "Age", "ETag", "Content-Length", "bytes", "sha256"):
            # JSON escapes control characters and prevents injected log lines.
            print(f"HTTP {header}: {json.dumps(metadata.get(header), ensure_ascii=True)}")
    if len(timestamps) == 1:
        print(f"Timestamp feed originale: {json.dumps(timestamps[0], ensure_ascii=True)}")
    stamp, assumed = parse_feed_timestamp(timestamps)
    age = now - stamp
    print(f"Timestamp feed: {stamp.isoformat()}")
    print(f"Timestamp feed UTC: {stamp.astimezone(timezone.utc).isoformat()}")
    if assumed:
        print("Timestamp senza fuso: interpretato come UTC.")
    print(f"Eta feed: {age.total_seconds()/3600:.2f} ore (limite {max_age_hours})")
    if metadata is not None:
        server = http_timestamp(metadata.get("Date"))
        modified = http_timestamp(metadata.get("Last-Modified"))
        if server is not None:
            print(f"Scarto Date HTTP / sistema: {(server-now).total_seconds():.0f} secondi")
        if modified is not None:
            delta = (stamp-modified).total_seconds()
            print(f"Scarto timestamp XML / Last-Modified: {delta:.0f} secondi")
            if delta > 0:
                print("[DIAGNOSTICA] Timestamp XML successivo a Last-Modified; metadati da verificare.")
        else:
            print("[DIAGNOSTICA] Last-Modified assente o non valido.")
    # La decisione STRICT viene sempre tentata per prima.
    sys.stdout.flush()
    if allow_debian_time_compat and suite not in DEBIAN_RELEASES:
        raise OvalError("Compatibilita temporale ammessa soltanto su Debian 12/13.")
    try:
        validate_freshness(timestamps, max_age_hours, now)
    except OvalError:
        if not allow_debian_time_compat or age >= -timedelta(hours=2) or not 1 <= max_age_hours <= 720:
            raise
        candidate = debian_time_compat(suite, stamp, max_age_hours, metadata, now)
        print(f"Timestamp feed reinterpretato UTC (ipotesi): {candidate.isoformat()}")
        print("Attendibilita temporale feed: DEBIAN_COMPAT")
        print("[WARNING] Eccezione temporale Debian esplicita; data XML non confermata.", flush=True)
        return True
    print("Attendibilita temporale feed: STRICT", flush=True)
    return False


def open_details(path):
    # Il file deve essere precreato in una directory protetta dal chiamante.
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(fd)
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
            or meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != 0o600 or meta.st_size != 0):
            raise OvalError("File dettagli non regolare, non protetto o non vuoto.")
        return os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        os.close(fd)
        raise


def emit_details(group, cls, refs, stream, limit=100):
    interesting = [(i, st) for i, st in sorted(group.items())
                   if st in {"true", "unknown", "error", "not evaluated"}]
    if stream is not None:
        for ident, state in interesting:
            record = {"definition_id": ident, "class": cls, "state": state,
                      "references": sorted(refs.get(ident, ()))}
            stream.write(json.dumps(record, sort_keys=True) + "\n")
        print(f"  Dettagli strutturati registrati: {len(interesting)}")
    else:
        for ident, state in interesting[:limit]:
            print(f"  [{cls.upper()} {state.upper()}] {ident} {' '.join(sorted(refs.get(ident, ())))}")
        if len(interesting) > limit:
            print(f"  Altri dettagli non mostrati: {len(interesting)-limit}")


def result_states(path, expected):
    found = {}
    systems = 0
    sections = 0
    root = RES + "oval_results"
    system = (root, RES + "results", RES + "system")
    group = system + (RES + "definitions",)
    entry = group + (RES + "definition",)

    def visit(stack, attrs):
        nonlocal systems, sections
        if len(stack) == 1 and stack != (root,):
            raise OvalError("Documento OVAL Results non valido.")
        if stack == system:
            systems += 1
        if stack == group:
            sections += 1
        if stack != entry:
            return
        ident = attrs.get("definition_id", "")
        state = attrs.get("result", "")
        if ident not in expected or ident in found:
            raise OvalError("Risultato sconosciuto o duplicato.")
        if attrs.get("version") != expected[ident][0] or state not in STATES:
            raise OvalError("Versione o stato risultato non valido.")
        found[ident] = state

    stream_xml(path, MAX_RESULTS, visit)
    if systems != 1 or sections != 1 or set(found) != set(expected):
        raise OvalError("Report incompleto: risultati non corrispondenti al feed.")
    return found


def results(path, expected):
    found = result_states(path, expected)
    patch = {ident: state for ident, state in found.items() if expected[ident][1] == "patch"}
    inventory = {ident: state for ident, state in found.items() if expected[ident][1] == "inventory"}
    return patch, inventory


def summarize(patch, inventory, detail_stream=None, refs=None):
    counts = Counter(patch.values())
    incomplete = {"unknown", "error", "not evaluated"}
    print(f"Definizioni patch: {len(patch)}")
    for key in ("true", "false", "not applicable", "error", "unknown", "not evaluated"):
        print(f"  {key}: {counts[key]}")
    emit_details(patch, "patch", refs or {}, detail_stream)
    if detail_stream is not None:
        emit_details({i: st for i, st in inventory.items() if st in incomplete}, "inventory", refs or {}, detail_stream)
    if not inventory or "true" not in inventory.values() or any(v in incomplete for v in inventory.values()):
        print("[ERROR] Inventario piattaforma non confermato.")
        return 2
    if any(counts[x] for x in incomplete) or not (counts["true"] + counts["false"]):
        print("[ERROR] Valutazione patch incompleta o non verificabile.")
        return 2
    return 10 if counts["true"] else 0


def summarize_debian(found, expected, refs, detail_stream=None):
    incomplete = {"unknown", "error", "not evaluated"}
    has_findings = False
    invalid = False
    for cls in ("patch", "vulnerability"):
        group = {ident: state for ident, state in found.items() if expected[ident][1] == cls}
        counts = Counter(group.values())
        print(f"Definizioni {cls}: {len(group)}")
        for key in ("true", "false", "not applicable", "error", "unknown", "not evaluated"):
            print(f"  {key}: {counts[key]}")
        if any(counts[x] for x in incomplete) or not (counts["true"] + counts["false"]):
            invalid = True
        has_findings |= bool(counts["true"])
        emit_details(group, cls, refs, detail_stream)
    if invalid:
        print("[ERROR] Valutazione Debian parziale o non verificabile.")
        return 2
    return 10 if has_findings else 0


def xsd_options():
    # OpenSCAP 1.2: Schematron opt-in; newer OpenSCAP: opt-out.
    # Probe capabilities before validating; never retry a rejected feed.
    help_result = subprocess.run([OSCAP, "oval", "validate", "--help"],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 timeout=30, check=False,
                                 env={**os.environ, "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    if help_result.returncode != 0:
        raise OvalError(f"Diagnostica opzioni OpenSCAP fallita (codice {help_result.returncode}).")
    options = set(re.findall(rb"^\s*(--[a-z][a-z-]*)(?=[\s,=]|$)",
                             help_result.stdout or b"", re.M))
    if b"--definitions" not in options:
        raise OvalError("OpenSCAP: validazione OVAL Definitions non verificabile.")
    if b"--skip-schematron" in options:
        return ["--definitions", "--skip-schematron"]
    if b"--schematron" in options:
        return ["--definitions"]
    raise OvalError("OpenSCAP: modalita di validazione XSD non riconosciuta.")


def evaluate(defs, report, diagnostic, timeout=3600):
    options = xsd_options()
    print("Opzioni validazione OpenSCAP: " + " ".join(options), flush=True)
    print("Validazione XSD OpenSCAP (timeout 300 s)...", flush=True)
    validated = subprocess.run([OSCAP, "oval", "validate", *options, str(defs)],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300, check=False)
    if validated.returncode:
        print((validated.stdout or b"")[-6000:].decode("utf-8", "replace"), file=sys.stderr)
        raise OvalError(f"Validazione XSD fallita (codice {validated.returncode}).")
    print(f"Scansione OpenSCAP (timeout {timeout} s)...", flush=True)
    started = time.monotonic()
    with diagnostic.open("xb") as out:
        result = subprocess.run(
            [OSCAP, "oval", "eval", "--without-syschar", "--results", str(report), str(defs)],
            stdout=out, stderr=subprocess.STDOUT, timeout=timeout, check=False,
            env={**os.environ, "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"},
        )
    print(f"Durata scansione: {time.monotonic()-started:.2f} secondi", flush=True)
    if result.returncode:
        with diagnostic.open("rb") as data:
            data.seek(max(0, diagnostic.stat().st_size - 6000))
            print(data.read().decode("utf-8", "replace"), file=sys.stderr)
        raise OvalError(f"OpenSCAP terminato con codice {result.returncode}.")


def scan(suite, downloader=fetch, evaluator=evaluate, max_age_hours=DEFAULT_MAX_AGE, detail_stream=None,
         allow_debian_time_compat=False):
    if allow_debian_time_compat and suite not in DEBIAN_RELEASES:
        raise OvalError("Compatibilita temporale ammessa soltanto su Debian 12/13.")
    print(f"Feed OVAL: {feed_url(suite)}", flush=True)
    with tempfile.TemporaryDirectory(prefix="sysguard-oval-") as directory:
        root = Path(directory)
        compressed, defs, report = (root/x for x in ("feed.bz2", "feed.xml", "results.xml"))
        metadata = downloader(suite, compressed)
        if compressed.stat().st_size > MAX_COMPRESSED:
            raise OvalError("Feed compresso troppo grande.")
        decompress(compressed, defs)
        refs = {}
        timestamps = []
        expected = definitions(defs, suite, refs, timestamps)
        compat = report_freshness(timestamps, max_age_hours, metadata, suite=suite,
                                  allow_debian_time_compat=allow_debian_time_compat)
        print(f"Definizioni feed: {len(expected)}", flush=True)
        evaluator(defs, report, root/"oscap.log")
        print("Verifica risultati XML...", flush=True)
        if suite in DEBIAN_RELEASES:
            rc = summarize_debian(result_states(report, expected), expected, refs, detail_stream)
            return {0:11, 10:12}.get(rc,rc) if compat else rc
        patch, inventory = results(report, expected)
        return summarize(patch, inventory, detail_stream, refs)


def local_suite():
    helper = Path(__file__).resolve().with_name("sysguard-platform.py")
    m = runpy.run_path(str(helper))
    data = m["read_release"]()
    if m["profile"](data) not in {("TARGET", "oval"), ("TARGET", "debsecan")}:
        raise OvalError("OVAL disponibile esclusivamente sulle piattaforme obiettivo Debian e Ubuntu.")
    return data["VERSION_CODENAME"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scan", action="store_true", required=True)
    parser.add_argument("--timeout", type=int, default=3600, help="Timeout della scansione in secondi (30-7200)")
    parser.add_argument("--max-feed-age-hours", type=int, default=DEFAULT_MAX_AGE)
    parser.add_argument("--allow-debian-feed-time-anomaly", action="store_true",
                        help="Eccezione esplicita Debian -04:00; esito con riserva")
    parser.add_argument("--details-output", type=Path, help="File JSONL precreato, vuoto, 0600")
    args = parser.parse_args()
    if not 1 <= args.max_feed_age_hours <= 720:
        parser.error("eta feed fuori intervallo 1-720 ore")
    if not 30 <= args.timeout <= 7200:
        parser.error("timeout fuori intervallo 30-7200 secondi")
    try:
        suite = local_suite()
        if os.geteuid() != 0:
            raise OvalError("La scansione OVAL richiede i privilegi root.")
        if not os.path.isfile(OSCAP) or not os.access(OSCAP, os.X_OK):
            raise OvalError("OpenSCAP non disponibile.")
        with (open_details(args.details_output) if args.details_output else nullcontext(None)) as detail_stream:
            rc = scan(suite, evaluator=lambda d,r,l: evaluate(d,r,l,timeout=args.timeout),
                      max_age_hours=args.max_feed_age_hours, detail_stream=detail_stream,
                      allow_debian_time_compat=args.allow_debian_feed_time_anomaly)
            if detail_stream is not None:
                detail_stream.flush()
                os.fsync(detail_stream.fileno())
            return rc
    except KeyboardInterrupt:
        print("[ERROR] OVAL interrotto.", file=sys.stderr)
        return 130
    except (OvalError, OSError, ValueError, EOFError, expat.ExpatError, subprocess.SubprocessError) as exc:
        sys.stdout.flush()
        print(f"[ERROR] OVAL: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
