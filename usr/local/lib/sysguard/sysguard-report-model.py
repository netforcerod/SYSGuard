#!/usr/bin/python3
"""C1: pure validation/aggregation for synthetic report records.
No scanner, filesystem, native log parsing or runtime integration.
"""
import re
from copy import deepcopy
from datetime import datetime

SCHEMA_VERSION = 1
TEMP_SCHEMA_VERSION = 2
HARDENING_SCHEMA_VERSION = 3
AIDE_SCHEMA_VERSION = 5
TEMP_KEYS = {"unique_temp_ids", "temp_findings"}
MODULES = ("aide", "rkhunter", "lynis", "debsecan", "oval", "cve_correlation")
STATES = {"OK", "WARNING", "ERROR", "SKIPPED", "NOT_APPLICABLE", "NOT_REQUESTED", "NOT_RUN"}
NO_RESULT = {"SKIPPED", "NOT_APPLICABLE", "NOT_REQUESTED", "NOT_RUN"}
ASSURANCE = {"normal", "reserve", "not_assessed"}
COUNTERS = ("controls_ok", "warnings", "errors", "skipped", "feed_warnings")
MODES = {"aide", "check", "offline", "check-hardening", "lynis", "rkhunter", "debsecan", "oval", "vulnerabilities", "vulnerabilities-all"}

class ContractError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise ContractError(message)

def uint(value):
    return type(value) is int and value >= 0

def safe_text(value):
    return isinstance(value, str) and bool(value.strip()) and not any(
        ord(c) < 32 or 127 <= ord(c) <= 159 for c in value
    )

def counters():
    return dict.fromkeys(COUNTERS, 0)

def validate_metrics(module, metrics):
    require(isinstance(metrics, dict), "metriche non oggetto")
    keys = {
        "aide": {"added", "removed", "changed"},
        "rkhunter": {"warning_messages"},
        "lynis": {"hardening_index", "tests_executed", "tests_skipped", "warnings", "suggestions"},
        "debsecan": {"raw_findings", "unique_cves", "report", "review", "ignore"} | TEMP_KEYS,
        "oval": {"feed_definitions", "positive_definitions"},
        "cve_correlation": {"unique_debsecan", "unique_oval", "common", "only_debsecan", "only_oval", "union"} | TEMP_KEYS,
    }[module]
    require(set(metrics) <= keys, "metrica non prevista")
    require(all(v is None or uint(v) for v in metrics.values()), "metrica non valida")
    if TEMP_KEYS & set(metrics):
        require(TEMP_KEYS <= set(metrics) and all(uint(metrics[k]) for k in TEMP_KEYS), "metriche TEMP incomplete")
        unique, raw = metrics["unique_temp_ids"], metrics["temp_findings"]
        require(unique <= raw and bool(unique) == bool(raw), "contatori TEMP incoerenti")
        if module == "debsecan":
            require(all(uint(metrics.get(k)) for k in ("raw_findings", "unique_cves", "review")), "metriche debsecan incomplete")
            require(raw <= metrics["review"] and raw + metrics["unique_cves"] <= metrics["raw_findings"], "copertura TEMP incoerente")
    if metrics.get("hardening_index") is not None:
        require(metrics["hardening_index"] <= 100, "indice Lynis fuori intervallo")
    if module == "debsecan" and all(metrics.get(k) is not None for k in ("raw_findings", "report", "review", "ignore")):
        require(metrics["raw_findings"] == sum(metrics[k] for k in ("report", "review", "ignore")), "azioni debsecan incoerenti")
    if module == "oval" and all(metrics.get(k) is not None for k in ("feed_definitions", "positive_definitions")):
        require(metrics["positive_definitions"] <= metrics["feed_definitions"], "positivi OVAL incoerenti")
    if module == "cve_correlation" and all(metrics.get(k) is not None for k in keys - TEMP_KEYS):
        require(metrics["unique_debsecan"] == metrics["common"] + metrics["only_debsecan"], "correlazione Debian incoerente")
        require(metrics["unique_oval"] == metrics["common"] + metrics["only_oval"], "correlazione OVAL incoerente")
        require(metrics["union"] == metrics["common"] + metrics["only_debsecan"] + metrics["only_oval"], "unione incoerente")

def validate_record(record):
    require(isinstance(record, dict), "riga non oggetto")
    required = {"module", "status", "assurance", "reason", "started", "metrics"}
    optional = {"duration_ms", "native_exit", "helper_exit", "configuration", "legacy_config_ok"}
    require(required <= set(record) <= required | optional, "campi riga non validi")
    module, status, assurance = (record[k] for k in ("module", "status", "assurance"))
    require(isinstance(module,str) and isinstance(status,str) and isinstance(assurance,str) and module in MODULES and status in STATES and assurance in ASSURANCE, "stato/modulo sconosciuto")
    require(safe_text(record["reason"]), "motivo non valido")
    require(type(record["started"]) is bool, "started non booleano")
    is_derived = module == "cve_correlation"
    for k in ("duration_ms", "native_exit", "helper_exit"):
        require(record.get(k) is None or uint(record[k]), "campo numerico non valido")
    require(record.get("configuration") is None or safe_text(record["configuration"]), "configurazione non valida")
    validate_metrics(module, record["metrics"])
    if module == "debsecan" and record["metrics"].get("temp_findings",0):
        require(status == "WARNING", "segnalazioni TEMP senza avviso")
    if module == "cve_correlation" and record["metrics"].get("temp_findings",0):
        require(status == "OK" and record.get("helper_exit") == 10, "esito informativo TEMP incoerente")
    extra=record.get("legacy_config_ok",0)
    require(uint(extra) and extra<=1 and (extra==0 or (module=="aide" and status in ("OK","WARNING","ERROR"))), "contatore configurazione legacy incoerente")
    if status in NO_RESULT:
        require(not record["started"] and assurance == "not_assessed" and not any(v is not None for v in record["metrics"].values()), "dati di controllo non eseguito")
        require(all(record.get(k) is None for k in ("native_exit", "helper_exit", "duration_ms")), "codice/durata senza esecuzione")
    elif status in ("OK", "WARNING"):
        require(record["started"], "esito senza esecuzione")
    if not record["started"]:
        require(not any(v is not None for v in record["metrics"].values()), "metriche senza esecuzione")
    if is_derived:
        require(status not in ("WARNING", "SKIPPED"), "correlazione: stato non previsto")
    if assurance == "reserve":
        require(module == "oval" and status in ("OK", "WARNING"), "riserva non prevista nello schema 1")
    if module == "oval" and status in ("OK", "WARNING"):
        rc=record.get("helper_exit")
        require(rc == {("OK","normal"):0,("OK","reserve"):11,("WARNING","normal"):10,("WARNING","reserve"):12}.get((status,assurance)) and rc is not None, "esito OVAL incoerente")

def aggregate(records, global_errors=0, fatal=False, global_skipped=0):
    """Expected legacy counters, separate from row and scanner counts."""
    require(uint(global_errors) and uint(global_skipped) and type(fatal) is bool, "esito globale non valido")
    require(isinstance(records, list), "righe non lista")
    result=counters()
    result["errors"]=global_errors
    result["skipped"]=global_skipped
    seen=set()
    for r in records:
        validate_record(r)
        module, status = r["module"], r["status"]
        require(module not in seen, "modulo duplicato")
        seen.add(module)
        if status == "ERROR":
            result["errors"] += 1
        elif status == "SKIPPED":
            result["skipped"] += 1
        elif module != "cve_correlation":
            if status == "OK":
                result["controls_ok"] += 1
            elif status == "WARNING":
                result["warnings"] += 1
        result["controls_ok"] += r.get("legacy_config_ok",0)
        if r["assurance"] == "reserve":
            result["feed_warnings"] += 1
    # NOT_RUN must never produce a clean successful audit.
    blocked=any(r["status"]=="NOT_RUN" for r in records)
    require(not blocked or result["errors"] or fatal, "esecuzione incompleta senza errore")
    require(result["controls_ok"] or result["warnings"] or result["errors"] or fatal, "assenza di copertura: errore globale necessario")
    status = ("ERROR" if result["errors"] or fatal else
              "PARTIAL" if result["skipped"] else
              "RESERVE" if result["feed_warnings"] else
              "WARNING" if result["warnings"] else "OK")
    return {"counters":result, "status":status,
            "exit_code":1 if status=="ERROR" else 0 if status=="OK" else 10,
            "scanner_started":sum(r["started"] for r in records if r["module"]!="cve_correlation"),
            "incomplete":bool(blocked or fatal or result["skipped"])}

def utc_stamp(value):
    if not isinstance(value,str):
        return False
    try:
        dt=datetime.fromisoformat(value.replace("Z","+00:00"))
        return dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0
    except ValueError:
        return False

def snapshot(*, run_id, host, mode, log_path, records, sysguard_version,
             platform, started_utc, finished_utc, duration_ms, global_errors=0, fatal=False, global_skipped=0, preflight_failed=False, finalization=None):
    require(safe_text(run_id) and re.fullmatch(r"[A-Za-z0-9._-]{1,128}",run_id), "run_id non valido")
    require(safe_text(host), "host non valido")
    require(isinstance(mode,str) and mode in MODES, "modalità non supportata")
    require(safe_text(log_path) and log_path.startswith("/"), "log non assoluto")
    require(safe_text(sysguard_version), "versione non valida")
    require(isinstance(platform,dict) and set(platform)=={"id","version","codename","arch"} and all(safe_text(v) or v is None for v in platform.values()), "piattaforma non valida")
    require(utc_stamp(started_utc) and utc_stamp(finished_utc) and uint(duration_ms), "tempo non valido")
    # Wall-clock adjustments may invert timestamps: duration is monotonic.
    require(type(preflight_failed) is bool, "stato preflight non valido")
    summary=aggregate(records,global_errors,fatal,global_skipped)
    if preflight_failed:
        require(global_errors==1 and not global_skipped and not fatal and all(r["status"] in ("NOT_RUN","NOT_REQUESTED") for r in records), "preflight incoerente")
    require({r["module"] for r in records}==set(MODULES), "inventario moduli incompleto")
    if mode=="offline":
        for r in records:
            if r["module"] in ("debsecan","oval","cve_correlation"):
                require(r["status"]=="NOT_REQUESTED", "motore online in audit offline")
    if mode == "aide":
        require(not global_skipped, "salto globale fuori perimetro AIDE")
        for r in records:
            if r["module"] == "aide":
                states = {"NOT_RUN"} if preflight_failed else {"OK", "WARNING", "ERROR"}
                require(r["status"] in states, "stato AIDE incoerente")
                if not preflight_failed:
                    continue
            else:
                require(r["status"] == "NOT_REQUESTED", "modulo fuori perimetro AIDE")
            require(not r["metrics"] and r.get("configuration") is None,
                    "dati di modulo non eseguito in audit AIDE")
    if mode == "check-hardening":
        require(not global_skipped, "salto globale fuori perimetro hardening")
        requested = {"rkhunter", "lynis"}
        for r in records:
            if r["module"] in requested:
                states = {"NOT_RUN"} if preflight_failed else {
                    "OK", "WARNING", "ERROR", "SKIPPED"
                }
                require(r["status"] in states, "stato hardening incoerente")
            else:
                require(r["status"] == "NOT_REQUESTED"
                        and not r["started"]
                        and not r["metrics"]
                        and r.get("configuration") is None,
                        "modulo fuori perimetro hardening")
    by_module = {r["module"]: r for r in records}
    db, cor = by_module["debsecan"], by_module["cve_correlation"]
    dm, cm = db["metrics"], cor["metrics"]
    extended = any(TEMP_KEYS & set(r["metrics"]) for r in records)
    if extended and cor["status"] == "OK":
        require(TEMP_KEYS <= set(dm) and TEMP_KEYS <= set(cm), "correlazione TEMP incompleta")
        require(all(dm[k] == cm[k] for k in TEMP_KEYS), "correlazione TEMP discordante")
        require(dm.get("unique_cves") == cm.get("unique_debsecan"), "correlazione CVE discordante")
    schema_version = (
        AIDE_SCHEMA_VERSION if mode == "aide"
        else HARDENING_SCHEMA_VERSION if mode == "check-hardening"
        else TEMP_SCHEMA_VERSION if extended else SCHEMA_VERSION
    )
    result = {"schema_version":schema_version,"run_id":run_id,"host":host,"scope":"host",
            "mode":mode,"log_path":log_path,"sysguard_version":sysguard_version,
            "platform":deepcopy(platform),"started_utc":started_utc,"finished_utc":finished_utc,
            "duration_ms":duration_ms,"records":deepcopy(records),"global_errors":global_errors,
            "fatal":fatal,"summary":summary}
    if global_skipped:
        result["global_skipped"]=global_skipped
    if preflight_failed:
        result["preflight_failed"]=True
    if finalization is not None:
        require(isinstance(finalization,dict) and set(finalization)=={"cleanup","lock","process_exit_if_saved"}, "finalizzazione non valida")
        require(finalization["cleanup"] in ("OK","ERROR") and finalization["lock"] in ("OK","ERROR","NOT_VERIFIED"), "stato finalizzazione non valido")
        expected=1 if finalization["cleanup"]!="OK" or finalization["lock"]!="OK" else summary["exit_code"]
        require(type(finalization["process_exit_if_saved"]) is int and finalization["process_exit_if_saved"]==expected, "codice processo incoerente")
        result["finalization"]=deepcopy(finalization)
    return result
