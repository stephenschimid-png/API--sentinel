"""Static findings plus safe active checks against local crAPI."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.analyzers.findings import scan_with_findings
from app.core.gate import Authorization, Gate
from app.scanner import load_spec
from app.testing.auth_check import check_auth
from app.testing.response_check import check_responses

BASE = "http://127.0.0.1:8888"
SPEC = Path.home() / "crAPI-main/openapi-spec/crapi-openapi-spec.json"

static = scan_with_findings(load_spec(SPEC.read_bytes()))
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", 8888, "me", "my own local crAPI", expires)
endpoints = static["endpoints"]
paths = [e["path"] for e in endpoints if e["method"] == "GET" and "{" not in e["path"]]
report = {
    "static": static["findings"],
    "authentication": check_auth(Gate([allowed]), BASE, endpoints),
    "responses": check_responses(Gate([allowed]), BASE, paths),
}
Path("crapi-report.json").write_text(json.dumps(report, indent=2))

for item in static["findings"]:
    print("STATIC", item["severity"], item["endpoint"], "-", item["title"])
for name in ("authentication", "responses"):
    for item in report[name]["findings"]:
        print("ACTIVE", item["severity"], item["endpoint"], "-", item["title"])
    print(name, "not tested:", len(report[name]["not_tested"]))
print("passed login check:", len(report["authentication"]["passed"]))
