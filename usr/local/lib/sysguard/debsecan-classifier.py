#!/usr/bin/python3

# ============================================================
# SYSGuard v2.1 - Debsecan Classifier
# ============================================================

import sys
import re
import apt
from collections import Counter
import os

WHITELIST_FILE = "/usr/local/etc/sysguard/debsecan.whitelist"
VALID_ACTIONS = {"report", "review", "ignore"}
CVE_ID = r"CVE-[0-9]{4}-[0-9]{4,}"
TEMP_ID = r"TEMP-[0-9]{7,}-[0-9A-F]{6}"
FINDING = re.compile(
    rf"({CVE_ID}|{TEMP_ID})\s+"
    r"([a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?)"
    r"\s+\(fixed(?:,\s*obsolete)?\)"
)


def identifier_kind(identifier):
    if re.fullmatch(CVE_ID, identifier):
        return "CVE"
    if re.fullmatch(TEMP_ID, identifier):
        return "TEMP"
    raise ValueError(f"Identificativo debsecan non riconosciuto: {identifier!r}")

def classify_origin(origin, suite):
    if not origin.trusted:
        return "UNKNOWN"

    if (
        origin.origin == "Debian Backports"
        and origin.codename == f"{suite}-backports"
    ):
        return "BACKPORTS"

    if origin.origin == "Debian":
        if origin.codename == f"{suite}-security":
            return "DEBIAN_SECURITY"

        if origin.codename == f"{suite}-updates":
            return "DEBIAN_UPDATES"

        if origin.codename == suite:
            return "DEBIAN_STANDARD"

        return "UNKNOWN"

    if origin.origin == "Debian Backports":
        return "UNKNOWN"

    if origin.site and origin.origin:
        return "THIRD_PARTY"

    return "UNKNOWN"


def build_installed_index(cache):
    index = {}

    for package in cache:
        if not package.is_installed:
            continue

        architecture = package.installed.architecture

        index.setdefault(package.name, {})[
            architecture
        ] = package

    return index


def resolve_installed_package(index, name):
    base_name, separator, architecture = name.partition(":")

    candidates = index.get(base_name, {})

    if not candidates:
        return None, "UNKNOWN"

    if separator:
        package = candidates.get(architecture)

        if package is None:
            return None, "UNKNOWN"

        return package, None

    if len(candidates) != 1:
        return None, "AMBIGUOUS"

    return next(iter(candidates.values())), None



def classify_package(index, name, suite):
    result = {
        "package": name,
        "source": "-",
        "version": "-",
        "repository": "-",
        "architecture": "-",
        "category": "UNKNOWN",
    }

    package, resolution_error = resolve_installed_package(
        index, name
    )

    if resolution_error:
        result["category"] = resolution_error
        return result

    version = package.installed

    result["source"] = version.source_name
    result["version"] = version.source_version
    result["architecture"] = version.architecture

    origins = [
        origin
        for origin in version.origins
        if origin.archive != "now"
    ]

    identities = set()

    for origin in origins:
        category = classify_origin(origin, suite)

        if category == "THIRD_PARTY":
            repository = origin.site
        else:
            repository = origin.codename or "-"

        identities.add(
            (category, repository, origin.origin)
        )

    if not identities:
        return result

    if len(identities) != 1:
        result["category"] = "AMBIGUOUS"
        return result

    category, repository, _ = identities.pop()

    result["category"] = category
    result["repository"] = repository

    return result



def load_whitelist(path=WHITELIST_FILE):
    rules = []

    try:
        handle = open(path, encoding="utf-8")
    except FileNotFoundError:
        return rules

    with handle:
        for lineno, line in enumerate(handle, 1):
            line = line.strip()

            if not line or line.startswith("#"):
                continue

            fields = [
                field.strip()
                for field in line.split("|")
            ]

            if len(fields) != 7 or not all(fields):
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    "attesi 7 campi non vuoti"
                )

            (
                package,
                source,
                repository,
                version,
                arch,
                cve,
                action,
            ) = fields

            if action not in VALID_ACTIONS:
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    f"azione non valida: {action}"
                )

            for field in fields[:-1]:
                if "*" in field and field != "*":
                    raise ValueError(
                        f"Whitelist, riga {lineno}: "
                        "carattere jolly parziale non consentito"
                    )

            if package != "*" and not re.fullmatch(
                r"[a-z0-9][a-z0-9+.-]+", package
            ):
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    f"pacchetto binario non valido: {package}"
                )

            if arch != "*" and not re.fullmatch(
                r"[a-z0-9][a-z0-9-]*", arch
            ):
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    f"architettura non valida: {arch}"
                )

            if cve != "*" and not re.fullmatch(
                r"CVE-[0-9]{4}-[0-9]{4,}", cve
            ):
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    f"CVE non valida: {cve}"
                )

            if action == "ignore" and "*" in fields[:-1]:
                raise ValueError(
                    f"Whitelist, riga {lineno}: "
                    "ignore richiede tutti i campi specifici"
                )

            rules.append({
                "package": package,
                "source": source,
                "repository": repository,
                "version": version,
                "architecture": arch,
                "cve": cve,
                "action": action,
                "line": lineno,
            })

    return rules



def match_field(pattern, value):
    return pattern == "*" or pattern == value



def apply_whitelist(result, cve, rules):
    category = result["category"]

    if category in {"UNKNOWN", "AMBIGUOUS"}:
        return "review", None

    package = result["package"].partition(":")[0]

    matches = []

    for rule in rules:
        if (
            match_field(rule["package"], package)
            and match_field(
                rule["source"], result["source"]
            )
            and match_field(
                rule["repository"], result["repository"]
            )
            and match_field(
                rule["version"], result["version"]
            )
            and match_field(
                rule["architecture"], result["architecture"]
            )
            and match_field(rule["cve"], cve)
        ):
            matches.append(rule)

    if matches:
        priority = {
            "report": 0,
            "review": 1,
            "ignore": 2,
        }

        rule = min(
            matches,
            key=lambda r: priority[r["action"]]
        )

        return rule["action"], rule["line"]

    if category in {"BACKPORTS", "THIRD_PARTY"}:
        return "review", None

    return "report", None



def aggregate_finding(groups, result, identifier, action):
    """Aggregazione informativa: non cambia classificazione o whitelist."""
    source = result["source"]
    version = result["version"]
    category = result["category"]
    repository = result["repository"]
    package = result["package"]
    arch = result["architecture"]

    # Non unire provenienze non risolte o sorgenti non identificate.
    fallback = (package, arch) if (
        category in {"UNKNOWN", "AMBIGUOUS"}
        or not source or source == "-"
        or not version or version == "-"
        or not repository or repository == "-"
    ) else ("", "")
    key = (source, version, category, repository, *fallback)
    if key not in groups:
        groups[key] = {"raw": 0, "cves": set(), "temp_ids": set(),
                       "packages": set(), "actions": Counter()}
    group = groups[key]
    group["raw"] += 1
    group["cves" if identifier_kind(identifier) == "CVE" else "temp_ids"].add(identifier)
    group["packages"].add((package, arch))
    group["actions"][action] += 1


def print_source_groups(groups):
    print()
    print("Aggregazione informativa per sorgente/versione/provenienza:")
    print(f"  Gruppi: {len(groups)}")
    raw = sum(g["raw"] for g in groups.values())
    cve_pairs = sum(len(g["cves"]) for g in groups.values())
    temp_pairs = sum(len(g["temp_ids"]) for g in groups.values())
    distinct = cve_pairs + temp_pairs
    print(f"  Coppie CVE/gruppo: {cve_pairs}")
    print(f"  Coppie TEMP/gruppo: {temp_pairs}")
    print(f"  Ripetizioni aggregabili: {raw - distinct}")
    for key, group in sorted(groups.items(), key=lambda item: (-item[1]["raw"], item[0])):
        source, version, category, repository, *_ = key
        print(f"  {source} | {version} | {category} | {repository}")
        print(f"    Segnalazioni: {group['raw']} | CVE univoche: {len(group['cves'])}"
              f" | TEMP univoci: {len(group['temp_ids'])}")
        print("    Pacchetti: " + ", ".join(
            f"{pkg} [{arch}]" for pkg, arch in sorted(group["packages"])
        ))
        actions = group["actions"]
        print("    Azioni sulle segnalazioni grezze: "
              f"REPORT={actions['report']} REVIEW={actions['review']} IGNORE={actions['ignore']}")
    print("  Aggregazione informativa: nessuna segnalazione esclusa.")


def analyze_findings(lines, suite, rules):
    cache = apt.Cache()
    installed_index = build_installed_index(cache)
    package_cache = {}

    categories = Counter()
    actions = Counter()
    applied_rules = Counter()
    ignored_findings = []
    source_groups = {}

    unique_cves = set()
    unique_temp_ids = set()
    temp_findings = 0
    unique_packages = set()

    total = 0

    for line in lines:
        line = line.strip()

        if not line:
            continue

        match = FINDING.fullmatch(line)

        if not match:
            raise ValueError(
                f"Output debsecan non riconosciuto: {line!r}"
            )

        identifier, package = match.groups()
        kind = identifier_kind(identifier)

        total += 1
        (unique_cves if kind == "CVE" else unique_temp_ids).add(identifier)
        if kind == "TEMP":
            temp_findings += 1
        unique_packages.add(package)

        if package not in package_cache:
            package_cache[package] = classify_package(
                installed_index, package, suite
            )

        result = package_cache[package]

        # I TEMP sono provvisori: non riutilizzare regole CVE, neppure
        # quelle generiche. L'operatore deve sempre poterli revisionare.
        if kind == "TEMP":
            action, rule = "review", None
        else:
            action, rule = apply_whitelist(result, identifier, rules)

        categories[result["category"]] += 1
        actions[action] += 1
        aggregate_finding(source_groups, result, identifier, action)

        if action == "ignore":
            ignored_findings.append({
                "cve": identifier,
                "package": result["package"],
                "source": result["source"],
                "version": result["version"],
                "architecture": result["architecture"],
                "repository": result["repository"],
                "category": result["category"],
                "rule": rule,
            })


        if rule is not None:
            applied_rules[rule] += 1

    return {
        "total": total,
        "unique_cves": len(unique_cves),
        "unique_temp_ids": len(unique_temp_ids),
        "temp_findings": temp_findings,
        "unique_packages": len(unique_packages),
        "categories": categories,
        "actions": actions,
        "applied_rules": applied_rules,
        "ignored_findings": ignored_findings,
        "source_groups": source_groups,
    }


def format_ignored_findings(result):
    findings = result["ignored_findings"]

    if len(findings) != result["actions"]["ignore"]:
        raise ValueError(
            "Incoerenza nel conteggio delle esclusioni IGNORE"
        )

    lines = []

    for finding in findings:
        lines.extend([
            "[WHITELIST-IGNORE]",
            f"  CVE:          {finding['cve']}",
            f"  Pacchetto:    {finding['package']}",
            f"  Sorgente:     {finding['source']}",
            f"  Versione:     {finding['version']}",
            f"  Architettura: {finding['architecture']}",
            f"  Repository:   {finding['repository']}",
            f"  Categoria:    {finding['category']}",
            f"  Regola:       {finding['rule']}",
            "-" * 60,
        ])

    return "\n".join(lines)


def write_ignored_findings(result, filename):
    content = format_ignored_findings(result)

    if content:
        content += "\n"

    with open(filename, "w", encoding="utf-8") as handle:
        written = handle.write(content)

        if written != len(content):
            raise OSError(
                "Scrittura incompleta dei dettagli IGNORE"
            )

        handle.flush()
        os.fsync(handle.fileno())

    return len(result["ignored_findings"])


def print_analysis(result):
    categories = result["categories"]
    actions = result["actions"]

    debian = (
        categories["DEBIAN_STANDARD"]
        + categories["DEBIAN_SECURITY"]
        + categories["DEBIAN_UPDATES"]
    )

    print()
    print("RISULTATI ANALISI DEBSECAN")
    print("=" * 60)

    print(f"Segnalazioni complessive:    {result['total']:8}")
    print(f"CVE univoche:                {result['unique_cves']:8}")
    print(f"TEMP univoci:                {result['unique_temp_ids']:8}")
    print(f"Segnalazioni TEMP:           {result['temp_findings']:8}")
    print(f"Pacchetti coinvolti:         {result['unique_packages']:8}")

    print()
    print("Distribuzione per provenienza:")
    print(f"  Debian standard/security: {debian:8}")
    print(f"  Debian Backports:          {categories['BACKPORTS']:8}")
    print(f"  Repository di terze parti: {categories['THIRD_PARTY']:8}")
    print(f"  Provenienza sconosciuta:   {categories['UNKNOWN']:8}")
    print(f"  Provenienza ambigua:       {categories['AMBIGUOUS']:8}")

    print()
    print("Classificazione operativa:")
    print(f"  REPORT:                    {actions['report']:8}")
    print(f"  REVIEW:                    {actions['review']:8}")
    print(f"  IGNORE:                    {actions['ignore']:8}")

    print()
    print("Regole whitelist applicate:")
    if result["unique_temp_ids"]:
        print("  Identificativi TEMP: revisione obbligatoria; whitelist CVE non applicata.")

    if result["applied_rules"]:
        for rule, count in sorted(
            result["applied_rules"].items()
        ):
            print(f"  Riga {rule}: {count} segnalazioni")
    else:
        print("  Nessuna regola applicata.")

    print_source_groups(result["source_groups"])
    print("=" * 60)


def analysis_main(suite, filename, ignore_output=None):
    try:
        rules = load_whitelist()

        with open(filename, encoding="utf-8") as handle:
            result = analyze_findings(handle, suite, rules)

        if ignore_output is not None:
            written = write_ignored_findings(
                result, ignore_output
            )

            if written != result["actions"]["ignore"]:
                raise ValueError(
                    "Conteggio dettagli IGNORE non coerente"
                )

        print_analysis(result)

        if result["actions"]["ignore"] > 0:
            print(
                "Esclusioni IGNORE non ancora abilitate.",
                file=sys.stderr,
            )
            return 2

        if (
            result["actions"]["report"] > 0
            or result["actions"]["review"] > 0
        ):
            return 10

        return 0

    except Exception as exc:
        print(
            f"Errore analisi debsecan: {exc}",
            file=sys.stderr,
        )
        return 2


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--analyze":
        if len(sys.argv) == 4:
            return analysis_main(
                sys.argv[2],
                sys.argv[3],
            )

        if (
            len(sys.argv) == 6
            and sys.argv[4] == "--ignore-output"
            and sys.argv[5]
        ):
            return analysis_main(
                sys.argv[2],
                sys.argv[3],
                sys.argv[5],
            )

        print(
            f"Uso: {sys.argv[0]} --analyze SUITE FILE "
            "[--ignore-output FILE]",
            file=sys.stderr,
        )
        return 2

    if len(sys.argv) < 3:
        print(
            f"Uso: {sys.argv[0]} SUITE PACCHETTO...",
            file=sys.stderr,
        )
        return 2

    suite = sys.argv[1]
    packages = sys.argv[2:]

    cache = apt.Cache()
    installed_index = build_installed_index(cache)

    print("PACKAGE\tSOURCE\tVERSION\tREPOSITORY\tCATEGORY")

    for name in packages:
        result = classify_package(
            installed_index, name, suite
        )

        print(
            result["package"],
            result["source"],
            result["version"],
            result["repository"],
            result["category"],
            sep="\t",
        )

    return 0



if __name__ == "__main__":
    sys.exit(main())
