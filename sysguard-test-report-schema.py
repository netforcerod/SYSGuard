#!/usr/bin/env python3
"""Developer-only structural schema tests; optional jsonschema dependency."""
from pathlib import Path
import copy
import json
import runpy
from jsonschema import Draft202012Validator

p=Path(__file__).resolve().parent
H=runpy.run_path(str(p/"usr/local/lib/sysguard/sysguard-report-publish-cli.py"))
schema=json.loads((p/"REPORT-SCHEMA-v1.json").read_text())
Draft202012Validator.check_schema(schema)
v=Draft202012Validator(schema)
print("[PASS] Schema strutturale Draft 2020-12")
reports=[]
for name in ("offline","online","error"):
    r=json.loads((p/"report-lab"/f"EXAMPLE-{name}.json").read_text())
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
print("Totale: 10/10")
