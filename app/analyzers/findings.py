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
    mark_public_routes(findings)
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(findings, key=lambda finding: order[finding["severity"]])


def scan_with_findings(spec: dict[str, Any]) -> dict[str, Any]:
    result = scan(spec)
    result["findings"] = add_scheme_findings(spec, auth_findings(result["endpoints"]))
    return result


PUBLIC_ROUTES = {
    "signup",
    "register",
    "login",
    "login-with-token",
    "forget-password",
    "forgot-password",
    "reset-password",
    "check-otp",
}


def mark_public_routes(findings: list[dict[str, str]]) -> None:
    """Sign-in routes must work without login: list for review, don't rate as flaws."""
    for item in findings:
        if item["endpoint"].rstrip("/").split("/")[-1].lower() in PUBLIC_ROUTES:
            item["title"] = "Public sign-in route: review by hand"
            item["severity"] = "info"
            item["remediation"] = "Check rate limits, error messages and code or token expiry."
