"""Experimental, read-only dependency evidence (A2a).
No scanner invocation, configuration changes, network or package installation.
"""
from dataclasses import dataclass, asdict
import errno
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys

HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE / "sysguard-dependencies.py"))
P = runpy.run_path(str(HERE / "sysguard-platform.py"))
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
PKG = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9][a-z0-9-]*)?", re.ASCII)


@dataclass(frozen=True)
class Evidence:
    key: str
    role: str
    state: str
    runtime: str
    metadata: str
    paths: tuple[str, ...] = ()
    packages: tuple[tuple[str, str], ...] = ()
    candidates: tuple[str, ...] = ()
    reason: str = ""


def path_state(path):
    try:
        os.lstat(path)
    except FileNotFoundError:
        return "MISSING"
    except OSError:
        return "UNVERIFIED"
    try:
        s = os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "INVALID"
    except OSError as exc:
        return "INVALID" if exc.errno == errno.ELOOP else "UNVERIFIED"
    if not stat.S_ISREG(s.st_mode) or not os.access(path, os.X_OK):
        return "INVALID"
    return "PRESENT"


def execute(args):
    """Call only fixed system utilities selected by this module."""
    try:
        return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=5, check=False, env=ENV,
                              cwd="/", encoding="utf-8", errors="strict")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def owner(path, run=execute):
    response = run(["/usr/bin/dpkg-query", "-S", path])
    if response is None or response.returncode != 0:
        return None
    lines = response.stdout.splitlines()
    if len(lines) != 1:
        return None
    name, sep, owned = lines[0].partition(": ")
    return name if sep and owned == path and PKG.fullmatch(name) else None


def version(package, run=execute):
    if not PKG.fullmatch(package):
        return None
    response = run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", package])
    if response is None or response.returncode != 0:
        return None
    status, sep, number = response.stdout.partition("\t")
    return number if sep and len(status)==3 and status[1:]=="i " and number and not any(
        c.isspace() or ord(c)<32 or ord(c)==127 for c in number) else None


def owned_version(path, run=execute):
    # Alternatives and merged-/usr links: query only paths actually referring
    # to the same executable, never infer ownership from an installed candidate.
    resolved = os.path.realpath(path)
    variants = [resolved]
    for prefix in ("/usr/bin/", "/usr/sbin/"):
        if resolved.startswith(prefix):
            alias = resolved[4:]
            try:
                if os.path.samefile(resolved, alias):
                    variants.append(alias)
            except OSError:
                pass
    # An alternatives link often has no owner; only trust the resolved target
    # and equivalent historical /bin or /sbin path, not the link's own owner.
    found = {name for p in dict.fromkeys(variants) if (name := owner(p, run))}
    if len(found) != 1:
        return None
    name = found.pop()
    number = version(name, run)
    return (name, number) if number else None


PY_CODE = {
    "python": "import sys; sys.exit(0 if sys.version_info >= (3,10) else 4)",
    "python3-apt": """import sys
try:
 import apt
except ModuleNotFoundError as e:
 sys.exit(3 if e.name == 'apt' else 4)
except Exception:
 sys.exit(4)
""",
    "jsonschema": """import sys
try:
 import jsonschema
except ModuleNotFoundError as e:
 sys.exit(3 if e.name == 'jsonschema' else 4)
except Exception:
 sys.exit(4)
sys.exit(0 if hasattr(jsonschema, 'Draft202012Validator') else 4)
""",
    "tls-ca": """import os,re,ssl,stat,subprocess,sys
def probe():
 try:
    context=ssl.create_default_context()
    if context.cert_store_stats()['x509_ca'] > 0:
        return 0
    capath=ssl.get_default_verify_paths().capath
 except Exception:
    return 4
 # OpenSSL loads indexed CA directories on demand. A zero eager count
 # does not establish an invalid trust store. Check one usable .0 entry
 # independently, without altering the default context or connecting.
 if not capath:
    return 4
 try:
    with os.scandir(capath) as entries:
        indexed=[]
        for i,entry in enumerate(entries):
            if i>=4096:
                return 5
            if re.fullmatch(r'[0-9a-f]{8}[.]0',entry.name):
                indexed.append((entry.name,entry.path))
 except OSError:
    return 5
 if not indexed:
    return 4
 for name,path in sorted(indexed)[:32]:
    try:
        # CA files may be symlinks. Nonblocking open and fstat prevent
        # reading special files; bound the input before parsing.
        fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or not 0<s.st_size<=1048576:
                continue
            raw=f.read(1048577)
        if len(raw)>1048576 or raw.count(b'-----BEGIN CERTIFICATE-----')!=1:
            continue
        separate=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        separate.load_verify_locations(cadata=raw.decode('ascii'))
        if separate.cert_store_stats()['x509_ca']!=1:
            continue
        # Confirm the actual OpenSSL subject-hash index, not just its name.
        # openssl is optional here; without it the evidence is inconclusive.
        result=subprocess.run(['/usr/bin/openssl','x509','-subject_hash','-noout'],
            input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            timeout=1,check=False)
        if result.returncode==0 and result.stdout.strip()==name[:8].encode('ascii'):
            return 0
    except (OSError,ValueError,ssl.SSLError,subprocess.SubprocessError):
        continue
 return 5
sys.exit(probe())
""",
}


def python_check(key, run=execute):
    result = run(["/usr/bin/python3", "-I", "-B", "-c", PY_CODE[key]])
    if result is None:
        return "UNVERIFIED"
    return {0: "PRESENT", 3: "MISSING", 4: "INVALID"}.get(result.returncode, "UNVERIFIED")


def binary_groups(cap):
    if cap.key in ("python3-apt", "jsonschema", "tls-ca"):
        return ()
    if cap.key in ("aide", "rkhunter", "lynis"):
        return (cap.probes,)
    return tuple((p if p.startswith("/") else "/usr/bin/"+p,) for p in cap.probes
                 if p != "version>=3.10")


def inspect(cap, probe=path_state, run=execute, ownership=owned_version, *, metadata=True):
    paths = []
    packages = []
    missing_metadata = False
    def result(state, runtime, metadata, reason):
        return Evidence(cap.key,cap.role,state,runtime,metadata,tuple(paths),
                        tuple(dict.fromkeys(packages)),cap.packages,reason)
    for group in binary_groups(cap):
        for path in group:
            state = probe(path)
            if state != "MISSING":
                break
        if state != "PRESENT":
            return result(state,state,"NOT_CHECKED","required executable: "+path)
        paths.append(path)
    if cap.key in PY_CODE:
        state = python_check(cap.key,run)
        if state != "PRESENT":
            return result(state,state,"NOT_CHECKED",
                          "TLS: evidenza locale non conclusiva (caricamento differito o probe non completato)"
                          if cap.key=="tls-ca" and state=="UNVERIFIED" else "Python capability probe: "+cap.key)
    if not metadata:
        return result("AVAILABLE","PRESENT","NOT_CHECKED","presence/capability only")
    if paths:
        for path in paths:
            item = ownership(path,run)
            if item is None:
                missing_metadata = True
            else:
                packages.append(item)
    else:
        # Metadata for module / CA package is separate from import/trust evidence.
        for pkg in cap.packages:
            number = version(pkg,run)
            if number is None:
                missing_metadata = True
            else:
                packages.append((pkg,number))
    return result("VERSION_UNKNOWN" if missing_metadata else "AVAILABLE","PRESENT",
                  "UNVERIFIED" if missing_metadata else ("CANDIDATE_INSTALLED" if not paths else "OWNER_VERSION"),
                  "package metadata incomplete" if missing_metadata else "presence/capability only")


def inventory(platform, inspector=inspect):
    specs = list(D["CORE"] + D["MANAGEMENT"] + D["EXTRAS"])
    backend = D["TARGETS"].get(platform)
    excluded = []
    for module in D["MODULES"]:
        if module in ("oval","debsecan") and (backend is None or (module=="debsecan" and backend!="debsecan")):
            state = "UNVERIFIED" if backend is None else "NOT_APPLICABLE"
            excluded.append(Evidence(module,"module",state,"NOT_CHECKED","NOT_CHECKED",
                                     reason="backend not established" if backend is None else "platform exclusion"))
            continue
        specs.extend(D["module_dependencies"](module,platform))
    unique = {spec.key:spec for spec in specs}
    return tuple(inspector(spec) for spec in unique.values()) + tuple(excluded)


def main():
    if len(sys.argv)!=1:
        print("Uso: sysguard-dependency-probe.py",file=sys.stderr)
        return 2
    try:
        data=P["read_release"]()
    except (ValueError,OSError,UnicodeError):
        print("[ERROR] Identificazione piattaforma non disponibile.",file=sys.stderr)
        return 1
    platform=(data["ID"],data.get("VERSION_ID",""),data.get("VERSION_CODENAME",""))
    rows=inventory(platform)
    print(json.dumps({"profile":P["profile"](data)[0],"platform":platform,
                      "evidence":[asdict(row) for row in rows]},ensure_ascii=True,indent=2))
    # Laboratory exit is collection status, NOT an operational Doctor verdict.
    return 0


if __name__=="__main__":
    sys.exit(main())
