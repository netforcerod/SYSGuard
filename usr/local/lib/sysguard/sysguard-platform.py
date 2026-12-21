#!/usr/bin/python3
"""SYSGuard v2.3 - diagnostica di piattaforma, fase 1 (sola lettura)."""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import importlib.util

TARGETS = {
    ("debian", "12", "bookworm"): "debsecan",
    ("debian", "13", "trixie"): "debsecan",
    ("ubuntu", "22.04", "jammy"): "oval",
    ("ubuntu", "24.04", "noble"): "oval",
    ("ubuntu", "26.04", "resolute"): "oval",
}
KEYS = {"ID", "ID_LIKE", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME"}
TOKEN = re.compile(r"[a-z0-9][a-z0-9._-]*", re.ASCII)


def parse_release(content):
    result = {}
    for lineno, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, raw = line.partition("=")
        if key not in KEYS:
            continue
        if not sep or key in result:
            raise ValueError(f"Campo os-release non valido o duplicato: {key}")
        try:
            values = shlex.split(raw, comments=False, posix=True)
        except ValueError as exc:
            raise ValueError(f"os-release: riga {lineno}: {exc}") from exc
        if len(values) != 1 and raw:
            raise ValueError(f"os-release: valore non valido alla riga {lineno}")
        result[key] = values[0] if values else ""
    if not TOKEN.fullmatch(result.get("ID", "")):
        raise ValueError("ID sistema assente o non valido")
    for key in ("VERSION_ID", "VERSION_CODENAME"):
        if result.get(key) and not TOKEN.fullmatch(result[key]):
            raise ValueError(f"Campo {key} non valido")
    if any(not TOKEN.fullmatch(x) for x in result.get("ID_LIKE", "").split()):
        raise ValueError("ID_LIKE non valido")
    return result


def read_release(primary=Path("/etc/os-release"), fallback=Path("/usr/lib/os-release")):
    try:
        content = primary.read_text(encoding="utf-8")
    except FileNotFoundError:
        content = fallback.read_text(encoding="utf-8")
    return parse_release(content)


def profile(data):
    ident = data["ID"]
    key = (ident, data.get("VERSION_ID", ""), data.get("VERSION_CODENAME", ""))
    if key in TARGETS:
        return "TARGET", TARGETS[key]
    if ident in ("debian", "ubuntu") or set(data.get("ID_LIKE", "").split()) & {"debian", "ubuntu"}:
        return "UNVERIFIED", None
    return "UNSUPPORTED", None


def executable(path):
    return os.path.isfile(path) and os.access(path, os.X_OK)


def package_version(package):
    try:
        result = subprocess.run(
            ["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", package],
            capture_output=True, text=True, timeout=5, check=False,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if result.returncode:
        return None
    status, sep, version = result.stdout.partition("\t")
    if sep and len(status) == 3 and status[1:] == "i " and version.strip() and not any(c.isspace() for c in version):
        return version
    return None


def capability(package, paths, probe=executable, version=package_version):
    path = next((p for p in paths if probe(p)), None)
    if path is None:
        return "MISSING", "-", "-"
    number = version(package)
    return ("AVAILABLE" if number else "VERSION_UNKNOWN", path, number or "-")


def package_owner(path):
    try:
        result = subprocess.run(["/usr/bin/dpkg-query", "-S", path],
                                capture_output=True, text=True, timeout=5, check=False,
                                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    if result.returncode:
        return None
    # Only an unambiguous exact path; allow dpkg multiarch suffixes.
    lines = result.stdout.splitlines()
    if len(lines) != 1:
        return None
    package, sep, owned_path = lines[0].partition(": ")
    if sep and owned_path == path and re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?", package):
        return package
    return None


def inventory(backend, probe=executable, version=package_version, apt_probe=None, owner=package_owner):
    if apt_probe is None:
        apt_probe = lambda: importlib.util.find_spec("apt") is not None
    specs = [
        ("dpkg", "dpkg", ("/usr/bin/dpkg", "/usr/bin/dpkg-query"), True, True),
        ("APT", "apt", ("/usr/bin/apt",), True, True),
        ("Bash", "bash", ("/usr/bin/bash", "/bin/bash"), True, True),
        ("flock", "util-linux", ("/usr/bin/flock",), True, True),
        ("AWK", "mawk", ("/usr/bin/awk",), True, True),
        ("Python", "python3", ("/usr/bin/python3",), True, True),
        ("AIDE", "aide", ("/usr/bin/aide", "/usr/sbin/aide"), True, False),
        ("rkhunter", "rkhunter", ("/usr/bin/rkhunter", "/usr/sbin/rkhunter"), True, False),
        ("Lynis", "lynis", ("/usr/sbin/lynis", "/usr/bin/lynis"), True, False),
        ("debsecan", "debsecan", ("/usr/bin/debsecan",), backend == "debsecan", False),
        ("OpenSCAP", "openscap-scanner", ("/usr/bin/oscap",), backend in ("debsecan", "oval"), False),
    ]
    rows = []
    for name, pkg, paths, applicable, required in specs:
        if not applicable:
            rows.append((name, "NOT_APPLICABLE", "-", "-", required))
            continue
        if name == "OpenSCAP":
            path = next((p for p in paths if probe(p)), None)
            if path is None:
                state, path, number = "MISSING", "-", "-"
            else:
                actual_package = owner(path)
                number = version(actual_package) if actual_package else None
                state, number = ("AVAILABLE" if number else "VERSION_UNKNOWN"), number or "-"
        else:
            state, path, number = capability(pkg, paths, probe, version)
        if name == "dpkg" and not all(probe(p) for p in paths):
            state, path, number = "MISSING", "-", "-"
        # /usr/bin/awk is an alternatives symlink; don't infer mawk from its installation.
        if name == "AWK" and state != "MISSING":
            path = "/usr/bin/awk"
            resolved = os.path.basename(os.path.realpath(path))
            pkg = {"mawk": "mawk", "gawk": "gawk", "original-awk": "original-awk"}.get(resolved)
            number = version(pkg) if pkg else None
            state, number = ("AVAILABLE" if number else "VERSION_UNKNOWN"), number or "-"
        rows.append((name, state, path, number, required))
    if backend == "debsecan":
        try:
            found = apt_probe()
        except (ImportError, ValueError, OSError):
            found = False
        found = bool(found)
        number = version("python3-apt") if found else None
        rows.append(("python3-apt", ("AVAILABLE" if number else "VERSION_UNKNOWN") if found else "MISSING",
                     "modulo apt" if found else "-", number or "-", False))
    return rows


def doctor_status(platform, rows):
    if platform == "UNSUPPORTED" or any(required and state == "MISSING" for _, state, _, _, required in rows):
        return 1
    if platform != "TARGET" or any(state in ("MISSING", "VERSION_UNKNOWN") for _, state, _, _, _ in rows):
        return 10
    return 0


def emit(kind, *args, **kwargs):
    # Enabled only by the explicit console entrypoint; no environment override.
    render=globals().get("SYSGUARD_RENDER")
    if render is None:
        print(*args, **kwargs)
    else:
        render(kind, *args, **kwargs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--system-info", action="store_true")
    modes.add_argument("--doctor", action="store_true")
    modes.add_argument("--backend", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        data = read_release()
    except (ValueError, OSError, UnicodeError) as exc:
        emit("error", f"[ERROR] Identificazione sistema: {exc}", file=sys.stderr)
        return 1
    state, backend = profile(data)
    if args.backend:
        print(backend or "none")
        return 0
    emit("title", "SYSGuard v2.4.2 - diagnostica piattaforma")
    print(f"Sistema: {data.get('PRETTY_NAME') or data['ID']}")
    print(f"ID: {data['ID']}")
    print(f"Versione: {data.get('VERSION_ID') or '-'}")
    print(f"Codename: {data.get('VERSION_CODENAME') or '-'}")
    print(f"ID_LIKE: {data.get('ID_LIKE') or '-'}")
    print(f"Architettura: {os.uname().machine}")
    emit({"UNSUPPORTED":"error", "UNVERIFIED":"reserve"}.get(state,"plain"),f"Profilo: {state}")
    print(f"Backend previsto: {backend or '-'}")
    print("TARGET = piattaforma obiettivo; non certificazione di compatibilita.")
    if not args.doctor:
        return {"TARGET": 0, "UNVERIFIED": 10, "UNSUPPORTED": 1}[state]
    rows = inventory(backend)
    emit("title", "\n=== CAPACITA RILEVATE ===")
    for name, status, path, number, required in rows:
        kind=("ok" if status=="AVAILABLE" else "error" if status=="MISSING" and required
              else "reserve" if status in ("MISSING","VERSION_UNKNOWN") else "plain")
        emit(kind, f"{name:<14} {status:<16} {number:<25} {path}")
    print("\nAVAILABLE = binario/modulo presente e versione pacchetto rilevata.")
    print("Non vengono eseguiti scanner, verificati report o modificati file.")
    print("OVAL alternativo su Debian e principale su Ubuntu; verifica operativa separata.")
    rc = doctor_status(state, rows)
    emit({0:"ok",10:"reserve",1:"error"}.get(rc,"error"), f"Esito diagnostica: {rc}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
