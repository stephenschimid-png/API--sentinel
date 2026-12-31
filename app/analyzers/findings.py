from typing import Any

from app.analyzers.schemes import add_scheme_findings
from app.scanner import scan

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

TITLES = {
    "not_declared": "No authentication declared",
    "not_required": "Authentication explicitly turned off",
    "optional": "Authentication is optional",
}


def auth_findings(endpoints: list[dict[str, Any]]) -> list[dict[str, str]]:
    findings = []
    for endpoint in endpoints:
        status = endpoint["authentication"]
        if status == "required":
            continue
        method, path = endpoint["method"], endpoint["path"]
        if method in WRITE_METHODS:
            severity = "high"
        else:
            severity = "low" if status == "optional" else "medium"
        findings.append(
            {
                "title": TITLES[status],
                "severity": severity,
                "confidence": "low",
                "endpoint": f"{method} {path}",
                "evidence": f"The specification shows authentication as '{status}'.",
                "remediation": "If this is not meant to be public, require authentication "
                "in the API and declare it in the specification.",
            }
        )
    order = {"high": 0, "medium": 1, "low": 2}
    return sorted(findings, key=lambda finding: order[finding["severity"]])


def scan_with_findings(spec: dict[str, Any]) -> dict[str, Any]:
    result = scan(spec)
    result["findings"] = add_scheme_findings(spec, auth_findings(result["endpoints"]))
    return result
