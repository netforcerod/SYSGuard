#!/usr/bin/env python3
"""Developer-only structural schema tests; optional jsonschema dependency."""
from pathlib import Path
import copy
import json
import runpy
from jsonschema import Draft202012Validator

p=Path(__file__).resolve().parents[2]
H=runpy.run_path(str(p/"usr/local/lib/sysguard/sysguard-report-publish-cli.py"))
schema=json.loads((p/"REPORT-SCHEMA-v1.json").read_text())
Draft202012Validator.check_schema(schema)
v=Draft202012Validator(schema)
print("[PASS] Schema strutturale Draft 2020-12")
reports=[]
for name in ("offline","online","error"):
    r=json.loads((p/"tests/reporting/lab"/f"EXAMPLE-{name}.json").read_text())
    rc=r["summary"]["exit_code"]
    s=H["finalize"](r,rc,rc,"OK","OK")
    v.validate(json.loads(H["P"]["serialize"](s,"json")))
    reports.append(s)
    print("[PASS] Export finale "+name)
for field,value in (("schema_version",2),("records",[]),("finalization",{}),("scope","container")):
    s=copy.deepcopy(reports[0]); s[field]=value
    assert not v.is_valid(s)
    print("[PASS] Rifiuto "+field)
s=copy.deepcopy(reports[0]); s["records"][0]["metrics"]["invalid_metric"]=1
assert not v.is_valid(s)
print("[PASS] Rifiuto metrica estranea")
s=copy.deepcopy(reports[0]); s["records"][1]=copy.deepcopy(s["records"][0])
assert not v.is_valid(s)
print("[PASS] Rifiuto modulo duplicato")
schema2=json.loads((p/"REPORT-SCHEMA-v2.json").read_text())
Draft202012Validator.check_schema(schema2)
v2=Draft202012Validator(schema2)
A=runpy.run_path(str(p/"tests/vulnerability/test-report-temp.py"))
new=json.loads(A["exported"](A["make_report"]([A["line"](A["TEMP"])])))
v2.validate(new)
print("[PASS] Export TEMP schema v2")
assert not v.is_valid(new)
print("[PASS] Schema v1 rifiuta v2")
assert not v2.is_valid(reports[1])
print("[PASS] Schema v2 rifiuta v1")
s=copy.deepcopy(new); s["records"][3]["metrics"].pop("temp_findings")
assert not v2.is_valid(s)
print("[PASS] Schema v2 rifiuta coppia incompleta")
s=copy.deepcopy(new); s["records"][3]["metrics"]["temp_findings"]=-1
assert not v2.is_valid(s)
print("[PASS] Schema v2 rifiuta contatore negativo")
schema3=json.loads((p/"REPORT-SCHEMA-v3.json").read_text())
Draft202012Validator.check_schema(schema3)
v3=Draft202012Validator(schema3)
print("[PASS] Schema hardening v3")

K=runpy.run_path(str(p/"tests/reporting/test-hardening-report.py"))

hardening_reports=[
    K["exported"](K["make_report"]()),
    K["exported"](K["make_report"]("SKIPPED","OK")),
    K["exported"](K["make_report"]("SKIPPED","SKIPPED")),
    K["exported"](K["make_report"](preflight=True)),
]

for label, report in zip(
    ("completo","parziale","senza copertura","preflight"),
    hardening_reports,
):
    v3.validate(report)
    print("[PASS] Export hardening "+label)

assert not v.is_valid(hardening_reports[0])
assert not v2.is_valid(hardening_reports[0])
print("[PASS] Schemi v1/v2 rifiutano v3")

assert not v3.is_valid(reports[0])
assert not v3.is_valid(new)
print("[PASS] Schema v3 rifiuta v1/v2")

s=copy.deepcopy(hardening_reports[0])
s["records"][0].update(status="OK",started=True,assurance="normal")
assert not v3.is_valid(s)
print("[PASS] Rifiuto modulo fuori perimetro")

s=copy.deepcopy(hardening_reports[0])
s["records"][1].update(status="NOT_RUN",started=False)
assert not v3.is_valid(s)
print("[PASS] Rifiuto NOT_RUN fuori dal preflight")

s=copy.deepcopy(hardening_reports[3])
s["records"][1]["status"]="SKIPPED"
assert not v3.is_valid(s)
print("[PASS] Rifiuto preflight incoerente")

s=copy.deepcopy(hardening_reports[0])
s["summary"]["scanner_started"]=3
assert not v3.is_valid(s)
print("[PASS] Rifiuto copertura superiore al perimetro")

print("Totale: 26/26")
