#!/usr/bin/python3
"""SYSGuard v2.1: test offline del classificatore e della whitelist.
Uso: /usr/bin/python3 sysguard-test-debsecan-classifier.py [CLASSIFICATORE]
Non richiede sudo, python3-apt, rete o modifiche ai file di sistema.
"""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import traceback
import types
from collections import Counter
from unittest.mock import patch

DEFAULT = "/usr/local/lib/sysguard/debsecan-classifier.py"
SUITE = "bookworm"
CVE = "CVE-2000-0001"

def eq(actual, expected):
    if actual != expected:
        raise AssertionError(f"Atteso: {expected!r}; ricevuto: {actual!r}")

def require(condition, message):
    if not condition:
        raise AssertionError(message)

def raises(error, function, *args):
    try:
        function(*args)
    except error:
        return
    raise AssertionError(f"Eccezione {error.__name__} non sollevata")

def origin(name="Debian", codename=SUITE, site="deb.debian.org",
           trusted=True, archive="oldstable"):
    return types.SimpleNamespace(origin=name, codename=codename, site=site,
                                 trusted=trusted, archive=archive)

def package(name="libtest", arch="amd64", version="2.0", source="src-test",
            origins=None, installed=True):
    v = types.SimpleNamespace(architecture=arch, source_name=source,
                              source_version=version,
                              origins=[origin()] if origins is None else origins)
    return types.SimpleNamespace(name=name, is_installed=installed, installed=v)

def run(m, root):
    passed = failed = 0
    def test(id_, label, function):
        nonlocal passed, failed
        try:
            function()
        except Exception:
            failed += 1
            print(f"[FAIL] {id_:5} {label}", flush=True)
            traceback.print_exc(file=sys.stdout)
        else:
            passed += 1
            print(f"[PASS] {id_:5} {label}", flush=True)

    def series(group, cases):
        for i, (label, fn) in enumerate(cases, 1):
            test(f"{group}{i:02}", label, fn)

    # A: classificazione delle origini.
    cases = [
        ("Debian standard", origin(), "DEBIAN_STANDARD"),
        ("Debian security", origin(codename="bookworm-security"), "DEBIAN_SECURITY"),
        ("Debian updates", origin(codename="bookworm-updates"), "DEBIAN_UPDATES"),
        ("Debian Backports", origin("Debian Backports", "bookworm-backports"), "BACKPORTS"),
        ("Terze parti", origin("deb.sury.org", site="packages.sury.org"), "THIRD_PARTY"),
        ("Origine non trusted", origin(trusted=False), "UNKNOWN"),
        ("Suite Debian differente", origin(codename="trixie"), "UNKNOWN"),
        ("Backports di altra suite", origin("Debian Backports", "trixie-backports"), "UNKNOWN"),
        ("Origine vuota", origin(name=""), "UNKNOWN"),
        ("Sito terze parti vuoto", origin("External", site=""), "UNKNOWN"),
    ]
    series("A", [(label, lambda o=o, e=e: eq(m.classify_origin(o, SUITE), e))
                 for label, o, e in cases])

    # B: indice APT e risoluzione multiarch.
    amd = package()
    i386 = package(arch="i386", version="1.9")
    common = package("test-common", arch="all")
    native = package("test-native")
    not_installed = package("test-absent", installed=False)
    same_amd = package("libsame", version="3.0")
    same_i386 = package("libsame", arch="i386", version="3.0")
    backport = package("linux-perf", version="6.12.95-1~bpo12+1", source="linux",
                       origins=[origin("Debian Backports", "bookworm-backports")])
    third = package("php8.2-zip", source="php8.2",
                    origins=[origin("deb.sury.org", site="packages.sury.org")])
    cache = [amd, i386, common, native, not_installed, same_amd, same_i386,
             backport, third]
    m.apt.Cache = lambda: cache
    index = m.build_installed_index(cache)
    test("B01", "Pacchetti non installati esclusi", lambda: eq("test-absent" in index, False))
    test("B02", "Numero installazioni indicizzate", lambda: eq(sum(map(len, index.values())), 8))
    resolutions = [
        ("libtest", None, "AMBIGUOUS"), ("libtest:amd64", amd, None),
        ("libtest:i386", i386, None), ("libtest:arm64", None, "UNKNOWN"),
        ("libsame", None, "AMBIGUOUS"), ("libsame:amd64", same_amd, None),
        ("libsame:i386", same_i386, None), ("test-common", common, None),
        ("test-common:all", common, None), ("test-common:amd64", None, "UNKNOWN"),
        ("test-native", native, None), ("test-native:i386", None, "UNKNOWN"),
        ("test-absent", None, "UNKNOWN"), ("inesistente", None, "UNKNOWN"),
    ]
    for i, (name, p, e) in enumerate(resolutions, 3):
        test(f"B{i:02}", name, lambda n=name, p=p, e=e: eq(m.resolve_installed_package(index,n), (p,e)))

    # C: classificazione del pacchetto e identità del repository.
    def classify(p):
        return m.classify_package(m.build_installed_index([p]), p.name, SUITE)
    def identity(p):
        r = classify(p)
        return r["category"], r["repository"]
    now = origin("", "", "", False, "now")
    series("C", [
        ("Versione sorgente e architettura", lambda: eq(
            m.classify_package(index,"libtest:amd64",SUITE),
            dict(package="libtest:amd64",source="src-test",version="2.0",
                 architecture="amd64",repository=SUITE,category="DEBIAN_STANDARD"))),
        ("Backports", lambda: eq(identity(backport), ("BACKPORTS","bookworm-backports"))),
        ("Sury", lambda: eq(identity(third), ("THIRD_PARTY","packages.sury.org"))),
        ("Solo archive now", lambda: eq(identity(package(origins=[now])), ("UNKNOWN","-"))),
        ("Origini identiche e now", lambda: eq(identity(package(origins=[origin(),origin(),now])),
                                                ("DEBIAN_STANDARD",SUITE))),
        ("Origini differenti", lambda: eq(identity(package(origins=[origin(),origin(codename="bookworm-security")])),
                                           ("AMBIGUOUS","-"))),
        ("Origine non trusted", lambda: eq(identity(package(origins=[origin(trusted=False)])),
                                            ("UNKNOWN",SUITE))),
        ("Pacchetto multiarch ambiguo", lambda: eq(m.classify_package(index,"libtest",SUITE)["category"],"AMBIGUOUS")),
        ("Pacchetto assente", lambda: eq(m.classify_package(index,"missing",SUITE)["category"],"UNKNOWN")),
        ("Architettura all preservata", lambda: eq(classify(common)["architecture"],"all")),
        ("Origini assenti", lambda: eq(identity(package(origins=[])), ("UNKNOWN","-"))),
    ])

    # D: parser whitelist, esclusivamente su file temporanei.
    path = root / "whitelist.txt"
    exact = ["libtest","src-test",SUITE,"2.0","amd64",CVE,"ignore"]
    generic = ["*"] * 6 + ["review"]
    def load(lines):
        path.write_text(lines, encoding="utf-8")
        return m.load_whitelist(str(path))
    def rule(fields):
        return " | ".join(fields)
    def changed(fields, i, value):
        out = list(fields); out[i] = value; return out
    def valid(fields):
        return lambda: eq(len(load(rule(fields))),1)
    def invalid(fields):
        return lambda: raises(ValueError,load,rule(fields))
    series("D", [
        ("REVIEW generica", valid(generic)),
        ("REPORT generica", valid(changed(generic,6,"report"))),
        ("IGNORE esatta", valid(exact)),
        ("IGNORE architettura all", valid(changed(exact,4,"all"))),
        ("Package con punto", valid(changed(exact,0,"php8.2"))),
        ("Package con +", valid(changed(exact,0,"libc++"))),
        ("Package con trattino", valid(changed(exact,0,"linux-perf"))),
        ("Commenti e righe vuote", lambda: eq(load("# commento\n\n"+rule(exact))[0]["line"],3)),
        ("Whitelist vuota", lambda: eq(load(""),[])),
        ("Whitelist assente", lambda: eq(m.load_whitelist(str(root/"missing-whitelist")),[])),
        ("CVE con sei cifre", valid(changed(exact,5,"CVE-2000-123456"))),
    ] + [(f"IGNORE con wildcard {name}",invalid(changed(exact,i,"*")))
         for i,name in enumerate(["package","source","repository","version","arch","CVE"])]
      + [(f"Wildcard parziale {name}",invalid(changed(generic,i,"x*")))
         for i,name in enumerate(["package","source","repository","version","arch","CVE"])]
      + [(f"Package non valido: {v!r}",invalid(changed(exact,0,v)))
         for v in ["libtest:amd64","libtest:i386","Libtest","lib test","lib/test","a",""]]
      + [
        ("Architettura non valida",invalid(changed(exact,4,"AMD64"))),
        ("CVE non valida",invalid(changed(exact,5,"CVE-ERRATA"))),
        ("Azione non valida",invalid(changed(exact,6,"skip"))),
        ("Campo arch vuoto",invalid(changed(exact,4,""))),
        ("Formato sei campi",invalid(exact[:-1])),
        ("Campo aggiuntivo",invalid(exact+["extra"])),
        ("Formato cinque campi",invalid(exact[:5])),
    ])

    # E: selettività, precedenza e fail-safe.
    result = m.classify_package(index,"libtest:amd64",SUITE)
    ignore = load(rule(exact))[0]
    review = dict(ignore,action="review",line=20)
    report = dict(ignore,action="report",line=30)
    def apply(r=result, cve=CVE, rules=None):
        return m.apply_whitelist(r,cve,[ignore] if rules is None else rules)
    series("E", [
        ("IGNORE esatta",lambda: eq(apply(),("ignore",1))),
        ("Package senza suffisso",lambda: eq(apply(dict(result,package="libtest")),("ignore",1))),
        ("IGNORE su all esatta",lambda: eq(apply(dict(result,architecture="all"),rules=[dict(ignore,architecture="all")]),("ignore",1))),
    ] + [(f"Campo differente {key}",lambda k=key,v=value: eq(apply(dict(result,**{k:v})),("report",None)))
         for key,value in [("package","libalt"),("source","alt"),("repository","alt"),("version","2.1"),
                           ("architecture","i386"),("architecture","arm64"),("architecture","all")]]
      + [
        ("CVE differente",lambda: eq(apply(cve="CVE-2000-0002"),("report",None))),
        ("UNKNOWN non ignorabile",lambda: eq(apply(dict(result,category="UNKNOWN")),("review",None))),
        ("AMBIGUOUS non ignorabile",lambda: eq(apply(dict(result,category="AMBIGUOUS")),("review",None))),
        ("REVIEW prevale",lambda: eq(apply(rules=[review,ignore]),("review",20))),
        ("REVIEW ordine inverso",lambda: eq(apply(rules=[ignore,review]),("review",20))),
        ("REPORT prevale su REVIEW",lambda: eq(apply(rules=[review,report]),("report",30))),
        ("REPORT prevale su IGNORE",lambda: eq(apply(rules=[ignore,report]),("report",30))),
        ("Tutte le azioni",lambda: eq(apply(rules=[ignore,review,report]),("report",30))),
        ("Tutte le azioni ordine inverso",lambda: eq(apply(rules=[report,review,ignore]),("report",30))),
        ("Debian senza regole",lambda: eq(apply(rules=[]),("report",None))),
        ("Backports senza regole",lambda: eq(apply(dict(result,category="BACKPORTS"),rules=[]),("review",None))),
        ("Terze parti senza regole",lambda: eq(apply(dict(result,category="THIRD_PARTY"),rules=[]),("review",None))),
        ("Wildcard REVIEW",lambda: eq(apply(rules=load(rule(generic))),("review",1))),
    ])

    # F: parser debsecan, contatori, cache e regole.
    line = f"{CVE} libtest:amd64 (fixed)"
    obsolete = f"{CVE} linux-perf (fixed, obsolete)"
    def analyze(lines, rules=()):
        return m.analyze_findings(lines,SUITE,rules)
    mixed = [line,line,obsolete,f"CVE-2000-0002 php8.2-zip (fixed)",
             f"{CVE} libtest (fixed)",f"{CVE} missing (fixed)"]
    def counters():
        r = analyze(mixed)
        eq((r["total"],r["unique_cves"],r["unique_packages"]),(6,2,5))
        eq(r["actions"],Counter(report=2,review=4))
        eq(r["categories"],Counter(DEBIAN_STANDARD=2,BACKPORTS=1,THIRD_PARTY=1,AMBIGUOUS=1,UNKNOWN=1))
        eq(sum(r["actions"].values()),r["total"])
        eq(sum(r["categories"].values()),r["total"])
    def counting_rules():
        r = analyze([line,line],[ignore])
        eq(r["applied_rules"],Counter({1:2}))
        eq(r["actions"],Counter(ignore=2))
        eq(len(r["ignored_findings"]),2)
    def cache_reuse():
        with patch.object(m,"classify_package",wraps=m.classify_package) as f:
            analyze([line,line,obsolete])
            eq(f.call_count,2)
    series("F",[
        ("Analisi vuota",lambda: eq(analyze([])["total"],0)),
        ("Righe bianche",lambda: eq(analyze(["","  ","\n"])["total"],0)),
        ("Fixed",lambda: eq(analyze([line])["actions"],Counter(report=1))),
        ("Fixed obsolete",lambda: eq(analyze([obsolete])["actions"],Counter(review=1))),
        ("Contatori e provenienza coerenti",counters),
        ("Conteggio regole ed esclusioni",counting_rules),
        ("Cache classificazione pacchetti",cache_reuse),
        ("CVE lunga",lambda: eq(analyze(["CVE-2000-123456 libtest:amd64 (fixed)"])["total"],1)),
    ]+[(f"Output rifiutato {bad!r}",lambda b=bad: raises(ValueError,analyze,[b]))
       for bad in ["Output non riconosciuto","CVE-2000-001 libtest (fixed)",
                   f"{CVE} libtest (unknown)",f"{CVE} libtest (fixed) extra",
                   f"{CVE} Libtest (fixed)",f"{CVE} libtest:i386:amd64 (fixed)"]])

    # G: output IGNORE e scrittura su file temporaneo.
    ignored = analyze([line],[ignore])
    empty = analyze([])
    outpath = root/"ignore-details.txt"
    def fmt():
        s=m.format_ignored_findings(ignored)
        for expected in ["[WHITELIST-IGNORE]",CVE,"libtest:amd64","src-test","2.0","amd64",
                         SUITE,"DEBIAN_STANDARD","Regola:       1"]:
            require(expected in s,f"Campo mancante: {expected}")
        eq(s.count("[WHITELIST-IGNORE]"),1)
    def write():
        eq(m.write_ignored_findings(ignored,str(outpath)),1)
        eq(outpath.read_text(),m.format_ignored_findings(ignored)+"\n")
    def write_empty():
        outpath.write_text("precedente")
        eq(m.write_ignored_findings(empty,str(outpath)),0)
        eq(outpath.read_text(),"")
    def short_write():
        handle=io.StringIO()
        with patch.object(handle,"write",return_value=0):
            with patch("builtins.open",return_value=handle):
                raises(OSError,m.write_ignored_findings,ignored,str(outpath))
    series("G",[
        ("Formattazione esclusione completa",fmt),
        ("Formattazione senza esclusioni",lambda: eq(m.format_ignored_findings(empty),"")),
        ("Contatore IGNORE incoerente",lambda: raises(ValueError,m.format_ignored_findings,dict(ignored,actions=Counter(ignore=2)))),
        ("Scrittura dettagli esatta",write),
        ("File dettagli azzerato",write_empty),
        ("Errore apertura file dettagli",lambda: raises(OSError,m.write_ignored_findings,ignored,str(root))),
        ("Scrittura incompleta rifiutata",short_write),
    ])

    # H: CLI e codici, con whitelist e APT sostituiti esclusivamente nel processo test.
    inputpath=root/"findings.txt"
    def cli(lines, rules=(), args=None, details=False):
        inputpath.write_text("\n".join(lines)+"\n",encoding="utf-8")
        argv=["classifier","--analyze",SUITE,str(inputpath)]
        if details:
            argv += ["--ignore-output",str(outpath)]
        if args is not None:
            argv=["classifier",*args]
        stdout,stderr=io.StringIO(),io.StringIO()
        with patch.object(m,"load_whitelist",return_value=list(rules)), patch.object(sys,"argv",argv):
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                rc=m.main()
        return rc,stdout.getvalue(),stderr.getvalue()
    def blocked(details):
        rc,out,err=cli([line],[ignore],details=details)
        eq(rc,2)
        require("Esclusioni IGNORE non ancora abilitate" in err,"Blocco IGNORE assente")
        require("[WHITELIST-IGNORE]" not in out,"Dettagli esposti sul terminale")
        if details:
            eq(outpath.read_text().count("[WHITELIST-IGNORE]"),1)
    def ok_cli():
        rc,out,err=cli([],details=True)
        eq(rc,0)
        eq(err,"")
        eq(outpath.read_text(),"")
        require("IGNORE:" in out,"Contatore IGNORE mancante")
    def display_cli():
        rc,out,err=cli([line],[review])
        eq(rc,10)
        require("Riga 20: 1 segnalazioni" in out,"Regola non visualizzata")
    def error_write():
        rc,out,err=cli([line],[ignore],args=["--analyze",SUITE,str(inputpath),"--ignore-output",str(root)])
        eq(rc,2)
        require("Errore analisi debsecan" in err,"Diagnostica assente")
    def invalid_whitelist():
        with patch.object(m,"load_whitelist",side_effect=ValueError("regola non valida")):
            stdout,stderr=io.StringIO(),io.StringIO()
            with contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                rc=m.analysis_main(SUITE,str(inputpath))
            eq(rc,2)
            require("regola non valida" in stderr.getvalue(),"Diagnostica assente")
    series("H",[
        ("Nessuna segnalazione e dettagli vuoti",ok_cli),
        ("REPORT codice 10",lambda: eq(cli([line])[0],10)),
        ("REVIEW codice 10 e riepilogo",display_cli),
        ("IGNORE bloccato con file dettagli",lambda: blocked(True)),
        ("IGNORE bloccato senza file dettagli",lambda: blocked(False)),
        ("IGNORE bloccato insieme a REPORT",lambda: eq(cli([line,"CVE-2000-0002 test-native (fixed)"],[ignore])[0],2)),
        ("Output invalido codice 2",lambda: eq(cli(["invalid"])[0],2)),
        ("Errore file dettagli codice 2",error_write),
        ("Whitelist invalida codice 2",invalid_whitelist),
        ("File scansione assente codice 2",lambda: eq(cli([],args=["--analyze",SUITE,str(root/"missing-input")])[0],2)),
        ("Argomenti analyze incompleti",lambda: eq(cli([],args=["--analyze",SUITE])[0],2)),
        ("Opzione dettagli sconosciuta",lambda: eq(cli([],args=["--analyze",SUITE,str(inputpath),"--wrong","file"])[0],2)),
        ("Opzione dettagli vuota",lambda: eq(cli([],args=["--analyze",SUITE,str(inputpath),"--ignore-output",""])[0],2)),
        ("CLI senza argomenti",lambda: eq(cli([],args=[])[0],2)),
        ("CLI classificazione pacchetto",lambda: eq(cli([],args=[SUITE,"libtest:amd64"])[0],0)),
    ])
    # I: aggregazione informativa per sorgente, versione e provenienza.
    def grouped(rows, rules=()):
        """rows: tuple (CVE, metadati, azione); test puro senza APT."""
        groups = {}
        for cve, meta, action in rows:
            m.aggregate_finding(groups, meta, cve, action)
        return groups

    def meta(pkg="pkg-a", **changes):
        base = dict(package=pkg, source="linux", version="6.12.95-1~bpo12+1",
                    category="BACKPORTS", repository="bookworm-backports",
                    architecture="amd64")
        return dict(base, **changes)

    def gcount(*metas):
        return len(grouped([(CVE, x, "review") for x in metas]))

    def identical():
        groups = grouped([(CVE, meta("pkg-a"), "review"),
                          (CVE, meta("pkg-b"), "review")])
        eq(len(groups), 1)
        g = next(iter(groups.values()))
        eq(g["raw"], 2)
        eq(g["cves"], {CVE})
        eq(g["packages"], {("pkg-a","amd64"), ("pkg-b","amd64")})

    def action_preservation():
        g = next(iter(grouped([(CVE, meta("pkg-a"), "report"),
                               (CVE, meta("pkg-b"), "review"),
                               (CVE, meta("pkg-c"), "ignore")]).values()))
        eq(g["actions"], Counter(report=1, review=1, ignore=1))
        eq(len(g["cves"]), 1)

    def real_scale():
        groups = grouped((f"CVE-2026-{i:04d}", meta(f"pkg-{j}"), "review")
                         for i in range(1,6202) for j in range(6))
        g = next(iter(groups.values()))
        eq((len(groups), g["raw"], len(g["cves"]), len(g["packages"])),
           (1,37206,6201,6))
        eq(g["actions"],Counter(review=37206))

    def totals():
        r = analyze(mixed)
        groups = r["source_groups"]
        eq(sum(g["raw"] for g in groups.values()),r["total"])
        actions=Counter()
        for g in groups.values():
            actions.update(g["actions"])
        eq(actions,r["actions"])

    def output_grouped():
        r=analyze([line,line])
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.print_analysis(r)
        output=buf.getvalue()
        eq(sum(x.strip().startswith("IGNORE:") for x in output.splitlines()),1)
        require("Ripetizioni aggregabili: 1" in output,"Aggregazione non riportata")
        require("nessuna segnalazione esclusa" in output,"Nota assente")

    series("I",[
        ("Stesso sorgente/versione/provenienza aggregato", identical),
        ("Versioni distinte",lambda: eq(gcount(meta(),meta("pkg-b",version="2")),2)),
        ("Sorgenti distinti",lambda: eq(gcount(meta(),meta("pkg-b",source="altro")),2)),
        ("Repository distinti",lambda: eq(gcount(meta(),meta("pkg-b",repository="altro")),2)),
        ("Categorie distinte",lambda: eq(gcount(meta(),meta("pkg-b",category="THIRD_PARTY")),2)),
        ("Origine UNKNOWN non accorpata",lambda: eq(gcount(meta(category="UNKNOWN"),meta("pkg-b",category="UNKNOWN")),2)),
        ("Origine AMBIGUOUS non accorpata",lambda: eq(gcount(meta(category="AMBIGUOUS"),meta("pkg-b",category="AMBIGUOUS")),2)),
        ("Sorgente mancante non accorpato",lambda: eq(gcount(meta(source="-"),meta("pkg-b",source="-")),2)),
        ("Versione mancante non accorpata",lambda: eq(gcount(meta(version="-"),meta("pkg-b",version="-")),2)),
        ("Repository mancante non accorpato",lambda: eq(gcount(meta(repository="-"),meta("pkg-b",repository="-")),2)),
        ("Architetture conservate",lambda: eq(next(iter(grouped([(CVE,meta(),"review"),(CVE,meta(architecture="i386"),"review")]).values()))["packages"],{("pkg-a","amd64"),("pkg-a","i386")})),
        ("Azioni originali conservate",action_preservation),
        ("Scenario AuditLab simulato 37206/6201",real_scale),
        ("Totali aggregati coerenti con grezzi",totals),
        ("Report e contatore IGNORE unico",output_grouped),
        ("Report vuoto mantiene codice 0",lambda: eq(cli([])[0],0)),
        ("IGNORE rimane bloccato",lambda: eq(cli([line],[ignore])[0],2)),
        ("REVIEW mantiene codice 10",lambda: eq(cli([obsolete])[0],10)),
    ])
    print("="*60)
    print(f"TEST SUPERATI: {passed}\nTEST FALLITI:  {failed}\nTEST TOTALI:   {passed+failed}")
    print("="*60)
    return int(failed != 0)

def main():
    if len(sys.argv)>2:
        print(f"Uso: {sys.argv[0]} [CLASSIFICATORE]",file=sys.stderr)
        return 2
    path=Path(sys.argv[1] if len(sys.argv)==2 else DEFAULT)
    try:
        source=path.read_text(encoding="utf-8")
        module=types.ModuleType("sysguard_classifier_test")
        module.__file__=str(path)
        # Import isolato: il vero modulo apt non viene caricato.
        fake_apt=types.ModuleType("apt")
        def no_cache():
            raise AssertionError("Cache APT non simulata")
        fake_apt.Cache=no_cache
        with patch.dict(sys.modules,{"apt":fake_apt}):
            exec(compile(source,str(path),"exec"),module.__dict__)
        required=["classify_origin","build_installed_index","resolve_installed_package",
                  "classify_package","load_whitelist","match_field","apply_whitelist",
                  "analyze_findings","format_ignored_findings","write_ignored_findings",
                  "print_analysis","analysis_main","main"]
        for name in required:
            require(callable(getattr(module,name,None)),f"Funzione mancante: {name}")
        print("="*60)
        print("SYSGUARD - NON REGRESSIONE CLASSIFICATORE PYTHON")
        print("="*60)
        with tempfile.TemporaryDirectory(prefix="sysguard-classifier-") as directory:
            return run(module,Path(directory))
    except Exception:
        traceback.print_exc()
        return 2

if __name__=="__main__":
    sys.exit(main())
