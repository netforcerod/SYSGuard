#!/usr/bin/python3
"""Suite indipendente: nessun audit, nessun accesso ai database AIDE."""
import runpy
from pathlib import Path
import tempfile
import subprocess
from unittest.mock import patch

m = runpy.run_path(str(Path(__file__).resolve().parents[2]/"usr/local/lib/sysguard/sysguard-platform.py"))
parse = m["parse_release"]
profile = m["profile"]
cap = m["capability"]
inventory = m["inventory"]
status = m["doctor_status"]
passed = failed = 0


def check(name, test):
    global passed, failed
    try:
        assert test()
        print("[PASS]", name)
        passed += 1
    except Exception as exc:
        print("[FAIL]", name, str(exc))
        failed += 1


def rejects(content):
    try:
        parse(content)
    except ValueError:
        return True
    return False


def fixture(ident, version, codename, like=""):
    return parse(f'ID={ident}\nVERSION_ID="{version}"\nVERSION_CODENAME={codename}\nID_LIKE="{like}"')


def rows(backend, missing=(), no_version=(), apt=True, owner="openscap-scanner"):
    return inventory(backend, probe=lambda p: p not in missing,
                     version=lambda p: None if p in no_version else "1.2.3",
                     apt_probe=lambda: apt, owner=lambda p: owner)


def row(items, name):
    return next(x for x in items if x[0] == name)


def fallback_test():
    with tempfile.TemporaryDirectory() as d:
        primary, fallback = Path(d)/"primary", Path(d)/"fallback"
        fallback.write_text("ID=debian\n")
        return m["read_release"](primary, fallback)["ID"] == "debian"


def malformed_primary():
    with tempfile.TemporaryDirectory() as d:
        primary, fallback = Path(d)/"primary", Path(d)/"fallback"
        primary.write_text("ID=\n")
        fallback.write_text("ID=debian\n")
        try:
            m["read_release"](primary, fallback)
        except ValueError:
            return True
        return False


def mock_package(stdout, rc=0):
    with patch.object(m["subprocess"], "run", return_value=subprocess.CompletedProcess([], rc, stdout, "")):
        return m["package_version"]("test")


def mock_owner(stdout, rc=0):
    with patch.object(m["subprocess"], "run", return_value=subprocess.CompletedProcess([], rc, stdout, "")):
        return m["package_owner"]("/usr/bin/oscap")


print("=" * 60)
print("SYSGUARD - NON REGRESSIONE PIATTAFORMA")
print("=" * 60)
for ident, version, codename, backend in [
    ("debian", "12", "bookworm", "debsecan"), ("debian", "13", "trixie", "debsecan"),
    ("ubuntu", "22.04", "jammy", "oval"), ("ubuntu", "24.04", "noble", "oval"),
    ("ubuntu", "26.04", "resolute", "oval")]:
    check(f"Profilo {ident} {version}", lambda: profile(fixture(ident, version, codename)) == ("TARGET", backend))
check("Debian futuro non verificato", lambda: profile(fixture("debian", "14", "forky")) == ("UNVERIFIED", None))
check("Debian codename incoerente", lambda: profile(fixture("debian", "13", "bookworm")) == ("UNVERIFIED", None))
check("Ubuntu codename incoerente", lambda: profile(fixture("ubuntu", "24.04", "jammy")) == ("UNVERIFIED", None))
check("Ubuntu 26.04 codename incoerente", lambda: profile(fixture("ubuntu", "26.04", "noble")) == ("UNVERIFIED", None))
check("Ubuntu 26.10 non LTS non verificato", lambda: profile(fixture("ubuntu", "26.10", "stonking")) == ("UNVERIFIED", None))
check("Resolute con ID derivata non verificato", lambda: profile(fixture("linuxmint", "26.04", "resolute", "ubuntu debian")) == ("UNVERIFIED", None))
check("Derivata Debian non verificata", lambda: profile(fixture("kali", "2026", "rolling", "debian")) == ("UNVERIFIED", None))
check("Derivata Ubuntu non verificata", lambda: profile(fixture("linuxmint", "22", "wilma", "ubuntu debian")) == ("UNVERIFIED", None))
check("Sistema non Debian-like", lambda: profile(fixture("fedora", "43", "")) == ("UNSUPPORTED", None))
check("Versione mancante", lambda: profile(parse("ID=debian")) == ("UNVERIFIED", None))
check("ID mancante", lambda: rejects("VERSION_ID=12"))
check("ID duplicato", lambda: rejects("ID=debian\nID=ubuntu"))
check("Virgolette non chiuse", lambda: rejects('ID="debian'))
check("Codename non valido", lambda: rejects("ID=debian\nVERSION_CODENAME='bad name'"))
check("Valore multiplo non quotato", lambda: rejects("ID=debian ubuntu"))
check("ID_LIKE non valido", lambda: rejects("ID=debian\nID_LIKE='hello; world'"))
check("Dati shell non eseguiti", lambda: parse("ID=debian\nPRETTY_NAME='$(false)'")["PRETTY_NAME"] == "$(false)")
check("Fallback os-release", fallback_test)
check("Nessun fallback su file malformato", malformed_primary)
check("Versione pacchetto installato", lambda: mock_package("ii \t1:2.3-4") == "1:2.3-4")
check("Pacchetto bloccato ma installato", lambda: mock_package("hi \t1.2") == "1.2")
check("Pacchetto rimosso", lambda: mock_package("rc \t1.2") is None)
check("Errore dpkg-query", lambda: mock_package("ii \t1.2", 1) is None)
check("Versione vuota", lambda: mock_package("ii \t") is None)
check("Binario mancante", lambda: cap("x", ("/x",), lambda p: False, lambda p: "1") == ("MISSING", "-", "-"))
check("Versione sconosciuta", lambda: cap("x", ("/x",), lambda p: True, lambda p: None)[0] == "VERSION_UNKNOWN")
check("Percorso alternativo", lambda: cap("x", ("/x", "/y"), lambda p: p == "/y", lambda p: "1")[1] == "/y")
check("Debian: OVAL applicabile", lambda: row(rows("debsecan"), "OpenSCAP")[1] == "AVAILABLE")
check("Jammy: proprietario libopenscap8 e versione disponibile", lambda: row(rows("oval", no_version=("openscap-scanner",), owner="libopenscap8"), "OpenSCAP")[1:] == ("AVAILABLE", "/usr/bin/oscap", "1.2.3", False))
check("OpenSCAP: proprietario ignoto", lambda: row(rows("oval", owner=None), "OpenSCAP")[1] == "VERSION_UNKNOWN")
check("OpenSCAP: proprietario senza versione", lambda: row(rows("oval", owner="libopenscap8", no_version=("libopenscap8",)), "OpenSCAP")[1] == "VERSION_UNKNOWN")
check("OpenSCAP binario mancante", lambda: row(rows("oval", missing=("/usr/bin/oscap",)), "OpenSCAP")[1] == "MISSING")
check("Proprietario dpkg esatto", lambda: mock_owner("libopenscap8: /usr/bin/oscap\n") == "libopenscap8")
check("Proprietario dpkg multiarch", lambda: mock_owner("libopenscap8:amd64: /usr/bin/oscap\n") == "libopenscap8:amd64")
check("Proprietario dpkg ambiguo", lambda: mock_owner("a: /usr/bin/oscap\nb: /usr/bin/oscap\n") is None)
check("Proprietario dpkg percorso diverso", lambda: mock_owner("libopenscap8: /usr/bin/other\n") is None)
check("Proprietario dpkg errore", lambda: mock_owner("libopenscap8: /usr/bin/oscap\n", 1) is None)
check("Ubuntu: debsecan non applicabile", lambda: row(rows("oval"), "debsecan")[1] == "NOT_APPLICABLE")
check("Derivata: nessun backend automatico", lambda: all(row(rows(None), n)[1] == "NOT_APPLICABLE" for n in ("debsecan", "OpenSCAP")))
check("Debian: Python apt mancante", lambda: row(rows("debsecan", apt=False), "python3-apt")[1] == "MISSING")
check("Ubuntu: Python apt non richiesto per OVAL", lambda: all(r[0] != "python3-apt" for r in rows("oval")))
check("AIDE assente", lambda: row(rows("debsecan", missing=("/usr/bin/aide", "/usr/sbin/aide")), "AIDE")[1] == "MISSING")
check("dpkg-query assente", lambda: row(rows("debsecan", missing=("/usr/bin/dpkg-query",)), "dpkg")[1] == "MISSING")
check("Status doctor: tutti disponibili", lambda: status("TARGET", [("test", "AVAILABLE", "-", "1", True)]) == 0)
check("Status doctor: scanner mancante", lambda: status("TARGET", [("test", "MISSING", "-", "-", False)]) == 10)
check("Status doctor: dipendenza base mancante", lambda: status("TARGET", [("test", "MISSING", "-", "-", True)]) == 1)
check("Status doctor: versione ignota", lambda: status("TARGET", [("test", "VERSION_UNKNOWN", "-", "-", True)]) == 10)
check("Status doctor: profilo non verificato", lambda: status("UNVERIFIED", []) == 10)
check("Status doctor: profilo non supportato", lambda: status("UNSUPPORTED", []) == 1)
check("Status doctor: backend non applicabile", lambda: status("TARGET", [("test", "NOT_APPLICABLE", "-", "-", False)]) == 0)
print("=" * 60)
print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed + failed}")
print("=" * 60)
raise SystemExit(bool(failed))
