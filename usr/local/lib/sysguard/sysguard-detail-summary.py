#!/usr/bin/python3
"""B2a: bounded display-only extracts; never used as scanner input."""
import re
import sys

MAX_LINE = 4096
MAX_DISPLAY = 512
MAX_SUMMARY = 96
MAX_DIAGNOSTICS = 8

NUMERIC = {
    "debsecan-raw": (),
    "debsecan-analysis": (
        "Segnalazioni complessive", "CVE univoche", "TEMP univoci", "Segnalazioni TEMP", "Pacchetti coinvolti",
        "  Debian standard/security", "  Debian Backports",
        "  Repository di terze parti", "  Provenienza sconosciuta",
        "  Provenienza ambigua", "  REPORT", "  REVIEW", "  IGNORE",
        "  Gruppi", "  Coppie CVE/gruppo", "  Coppie TEMP/gruppo", "  Ripetizioni aggregabili"),
    "oval": (
        "Definizioni feed", "Definizioni patch", "Definizioni vulnerability",
        "  true", "  false", "  not applicable", "  error", "  unknown",
        "  not evaluated", "  Dettagli strutturati registrati"),
    "correlation": (
        "Segnalazioni grezze debsecan --only-fixed", "CVE univoche debsecan",
        "TEMP univoci debsecan", "Segnalazioni TEMP debsecan",
        "Definizioni positive OVAL", "CVE univoche OVAL", "CVE comuni",
        "CVE solo debsecan", "CVE solo OVAL", "CVE univoche complessive",
        "Definizioni OVAL positive senza riferimento CVE"),
}
EXACT = {
    "debsecan-raw": (),
    "debsecan-analysis": (
        "RISULTATI ANALISI DEBSECAN", "Distribuzione per provenienza:",
        "Classificazione operativa:", "Esclusioni IGNORE non ancora abilitate.",
        "Aggregazione informativa per sorgente/versione/provenienza:",
        "  Aggregazione informativa: nessuna segnalazione esclusa.",
        "  Identificativi TEMP: revisione obbligatoria; whitelist CVE non applicata."),
    "oval": ("Timestamp senza fuso: interpretato come UTC.",
             "Verifica risultati XML...",
             "Attendibilita temporale feed: STRICT",
             "Attendibilita temporale feed: DEBIAN_COMPAT"),
    "correlation": (
        "CORRELAZIONE INFORMATIVA CVE DEBSECAN / OVAL",
        "Confronto per CVE, non per pacchetto/versione; nessuna esclusione.",
        "TEMP: evidenze Debian da revisionare, non correlabili per CVE; dettagli nel log grezzo debsecan.",
        "Assenza nell'altro motore non equivale a falso positivo o a sistema sicuro.",
        "Confronto di snapshot: contemporaneita e origine degli input non certificate."),
}
OVAL_PREFIX = (
    "Feed OVAL: ", "Orologio sistema UTC: ", "HTTP Date: ", "HTTP Last-Modified: ",
    "HTTP Age: ", "HTTP ETag: ", "HTTP Content-Length: ", "HTTP bytes: ",
    "HTTP sha256: ", "Timestamp feed originale: ", "Timestamp feed: ",
    "Timestamp feed UTC: ", "Timestamp feed reinterpretato UTC (ipotesi): ",
    "Eta feed: ", "Scarto Date HTTP / sistema: ", "Scarto timestamp XML / Last-Modified: ",
    "Opzioni validazione OpenSCAP: ", "Validazione XSD OpenSCAP (timeout ",
    "Scansione OpenSCAP (timeout ", "Durata scansione: ",
)
DETAIL_ID = re.compile(r"\bCVE-\d{4}-\d+|\bTEMP-[0-9]{7,}-[0-9A-F]{6}\b|\boval:[^\s]+", re.I)


def physical_lines(stream):
    """Bound memory even for a malformed megabyte-long physical line."""
    while True:
        chunk = stream.readline(MAX_LINE + 1)
        if not chunk:
            return
        if len(chunk) > MAX_LINE:
            while chunk and not chunk.endswith(b"\n"):
                chunk = stream.readline(MAX_LINE + 1)
            yield None
        else:
            yield chunk.removesuffix(b"\n")


def classify(kind, line):
    if (len(line) > MAX_DISPLAY or not line.isprintable()
            or DETAIL_ID.search(line)):
        return None
    if line in EXACT[kind]:
        return "summary"
    number = re.fullmatch(r"([^:]+): +[0-9]{1,12}", line)
    if number and number[1] in NUMERIC[kind]:
        return "summary"
    if kind == "oval" and line.startswith(OVAL_PREFIX):
        return "summary"
    if line.startswith(("[ERROR] ", "[WARNING] ", "[DIAGNOSTICA] ",
                        "Errore analisi debsecan: ", "error: ")):
        return "diagnostic"
    return None


def compact(kind, stream):
    if kind not in NUMERIC:
        raise ValueError("Tipo riepilogo non valido.")
    shown = diagnostics = omitted = 0
    for raw in physical_lines(stream):
        if raw is not None and not raw.strip():
            continue
        try:
            line = raw.decode("utf-8") if raw is not None else ""
        except UnicodeError:
            line = ""
        category = classify(kind, line) if line else None
        if category and shown < MAX_SUMMARY and (
                category != "diagnostic" or diagnostics < MAX_DIAGNOSTICS):
            yield line
            shown += 1
            if category == "diagnostic":
                diagnostics += 1
        else:
            omitted += 1
    if omitted:
        yield f"Righe non riportate nel riepilogo: {omitted}"


def main(args):
    if len(args) != 1 or args[0] not in NUMERIC:
        return 2
    try:
        for line in compact(args[0], sys.stdin.buffer):
            print(line)
        return 0
    except (OSError, ValueError):
        print("[ERROR] Riepilogo dettagli non disponibile.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
