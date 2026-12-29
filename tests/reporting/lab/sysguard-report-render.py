#!/usr/bin/python3
"""C2a: render an already collected, validated report; no scanner execution."""
import json
from pathlib import Path
import runpy

HERE=Path(__file__).resolve().parent
MODEL=runpy.run_path(str(HERE/"sysguard-report-model.py"))
ContractError=MODEL["ContractError"]

LABELS={"aide":"AIDE","rkhunter":"rkhunter","lynis":"Lynis","debsecan":"debsecan",
        "oval":"OpenSCAP OVAL","cve_correlation":"Correlazione CVE"}
MODES={"aide":"Integrita filesystem (AIDE)", "check":"Audit completo","offline":"Audit offline",
       "check-hardening":"Hardening e ricerca rootkit","lynis":"Lynis",
       "rkhunter":"rkhunter","debsecan":"debsecan","oval":"OpenSCAP OVAL",
       "vulnerabilities":"Vulnerabilita (backend automatico)",
       "vulnerabilities-all":"Vulnerabilita (tutti i backend applicabili)"}
STATUS={"OK":"ok","WARNING":"warning","ERROR":"error","SKIPPED":"reserve",
        "NOT_APPLICABLE":"info","NOT_REQUESTED":"info","NOT_RUN":"reserve"}
METRICS={
    "aide":{"added":"Aggiunti","removed":"Rimossi","changed":"Modificati"},
    "rkhunter":{"warning_messages":"Messaggi warning"},
    "lynis":{"hardening_index":"Hardening index","tests_executed":"Test eseguiti","tests_skipped":"Test saltati","warnings":"Warning","suggestions":"Suggerimenti"},
    "debsecan":{"raw_findings":"Segnalazioni grezze","unique_cves":"CVE univoche","unique_temp_ids":"TEMP univoci","temp_findings":"Segnalazioni TEMP","report":"REPORT","review":"REVIEW","ignore":"IGNORE"},
    "oval":{"feed_definitions":"Definizioni feed","positive_definitions":"Definizioni positive"},
    "cve_correlation":{"unique_debsecan":"CVE debsecan","unique_oval":"CVE OVAL","common":"Comuni","only_debsecan":"Solo debsecan","only_oval":"Solo OVAL","union":"CVE complessive","unique_temp_ids":"TEMP debsecan","temp_findings":"Segnalazioni TEMP"}
}
SUMMARY={"ERROR":("error","AUDIT TERMINATO CON ERRORI"),
         "PARTIAL":("reserve","AUDIT PARZIALE"),
         "RESERVE":("reserve","AUDIT CON RISERVA DI ATTENDIBILITA"),
         "WARNING":("warning","AUDIT COMPLETATO CON AVVISI"),
         "OK":("ok","AUDIT COMPLETATO SENZA AVVISI O ERRORI")}
INPUT_KEYS={"run_id","host","mode","log_path","records","sysguard_version","platform",
            "started_utc","finished_utc","duration_ms","global_errors","fatal"}
RULE="="*68

def verified(report):
    optional={"global_skipped","preflight_failed","finalization"}
    required=INPUT_KEYS|{"schema_version","scope","summary"}
    MODEL["require"](isinstance(report,dict) and required<=set(report)<=required|optional, "snapshot non valido")
    ref=MODEL["snapshot"](**{k:report[k] for k in INPUT_KEYS|(optional & set(report))})
    # Strict equality including JSON types (True is not an integer counter).
    MODEL["require"](json.dumps(ref,sort_keys=True)==json.dumps(report,sort_keys=True), "snapshot incoerente")
    return ref

def duration(ms):
    sec, rem=divmod(ms,1000)
    h,sec=divmod(sec,3600)
    m,s=divmod(sec,60)
    if h: return f"{h}h {m:02d}m {s:02d}s"
    if m: return f"{m}m {s:02d}s"
    return f"{s}.{rem:03d}s"

def metric_values(module,values):
    items=[]
    for key,label in METRICS[module].items():
        if key not in values: continue
        v=values[key]
        val="n/d" if v is None else str(v)+("/100" if key=="hardening_index" else "")
        items.append(f"{label}: {val}")
    return items

def lines(report):
    """Return typed, ANSI-free lines from a validated snapshot."""
    r=verified(report)
    p=r["platform"]
    summary=r["summary"]
    rows=[("title",RULE),("title",f"RIEPILOGO AUDIT SYSGuard v{r['sysguard_version']}"),("title",RULE),
          ("info",f"Host       : {r['host']}"),
          ("info",f"Sistema    : {p['id'] or 'n/d'} {p['version'] or 'n/d'} ({p['codename'] or 'n/d'}) / {p['arch'] or 'n/d'}"),
          ("info",f"Modalita   : {MODES[r['mode']]}"),
          ("info",f"{'Rilevazione' if r.get('preflight_failed') else 'Inizio'} UTC : {r['started_utc']}"),
          ("info","Durata     : audit non avviato" if r.get("preflight_failed") else f"Durata     : {duration(r['duration_ms'])}"),
          ("info",f"ID audit   : {r['run_id']}"),("title","-"*68)]
    by_module={x["module"]:x for x in r["records"]}
    for module in MODEL["MODULES"]:
        x=by_module[module]
        s=x["status"]
        tag=f"[{s}]"
        if x["assurance"]=="reserve": tag+=" [RESERVE]"
        style="reserve" if x["assurance"]=="reserve" else STATUS[s]
        rows.append((style,f"{LABELS[module]:<23} {tag}"))
        rows.append(("info",f"  {x['reason']}"))
        if x.get("legacy_config_ok"):
            rows.append(("info","  Configurazione AIDE legacy validata (contatore OK separato)."))
        if x.get("configuration") is not None:
            rows.append(("info",f"  Configurazione: {x['configuration']}"))
        if module=="oval" and x["status"] in ("OK","WARNING"):
            trust="DEBIAN_COMPAT" if x["assurance"]=="reserve" else "STRICT"
            rows.append(("reserve" if x["assurance"]=="reserve" else "info",f"  Attendibilita temporale feed: {trust}"))
        metrics=metric_values(module,x["metrics"])
        # Short lines, never truncate or invent metrics.
        for i in range(0,len(metrics),2):
            rows.append(("info","  "+" | ".join(metrics[i:i+2])))
        if module=="debsecan" and x["metrics"].get("temp_findings",0):
            rows.append(("warning","  TEMP: identificativi provvisori Debian, da revisionare."))
        if module=="cve_correlation" and x["metrics"].get("temp_findings",0):
            rows.append(("info","  TEMP fuori dal confronto CVE; evidenze preservate."))
        if x["status"]=="WARNING" and x["assurance"]=="not_assessed":
            rows.append(("reserve","  Evidenza non verificata."))
        if x["status"]=="ERROR":
            for key,label in (("native_exit","Codice motore"),("helper_exit","Codice helper")):
                if x.get(key) is not None:
                    rows.append(("info",f"  {label}: {x[key]}"))
        if x.get("duration_ms") is not None:
            rows.append(("info",f"  Durata: {duration(x['duration_ms'])}"))
    rows.append(("title","-"*68))
    if r.get("preflight_failed"):
        rows.append(("error","Preflight globale fallito; nessuno scanner avviato."))
    elif r.get("global_errors"):
        rows.append(("error",f"Errori globali: {r['global_errors']} (consultare il log)."))
    if r.get("global_skipped"):
        rows.append(("reserve","Controllo vulnerabilita saltato: nessun backend verificato."))
    c=summary["counters"]
    metrics=[
        ("info","Controlli OK (esito operativo)",c["controls_ok"]),
        ("warning" if c["warnings"] else "info","Avvisi",c["warnings"]),
        ("error" if c["errors"] else "info","Errori",c["errors"]),
        ("reserve" if c["skipped"] else "info","Moduli saltati",c["skipped"]),
        ("reserve" if c["feed_warnings"] else "info","Avvisi attendibilita feed",c["feed_warnings"]),
        ("info","Procedure di scansione avviate",summary["scanner_started"]),
    ]
    width=max(len(label) for _,label,_ in metrics)+3
    rows.extend((kind,f"{label:<{width}} : {value}") for kind,label,value in metrics)
    rows.append(("title","-"*68))
    kind,label=SUMMARY[summary["status"]]
    rows.append((kind,label))
    if summary["incomplete"]:
        rows.append(("reserve","Copertura incompleta: consultare le motivazioni."))
    rows.append(("info",f"Codice uscita audit: {summary['exit_code']}"))
    if "finalization" in r:
        fin=r["finalization"]
        rows.extend([("info",f"Pulizia temporanei: {fin['cleanup']}"),
                     ("info",f"Rilascio lock: {fin['lock']}"),
                     ("info",f"Codice processo se pubblicazione riuscita: {fin['process_exit_if_saved']}")])
    rows.extend([("info",f"Log dettagliato: {r['log_path']}"),
                 ("info","Esito riferito ai controlli e al perimetro dichiarati; non certifica la sicurezza del sistema."),
                 ("title",RULE)])
    return rows

def plain(report):
    return "".join(text+"\n" for _,text in lines(report))

def render(report,emit):
    for kind,text in lines(report):
        emit(kind,text)
