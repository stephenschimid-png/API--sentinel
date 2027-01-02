"""Call endpoints that should need a login, without one. All traffic uses the gate."""

import hashlib

import httpx

from app.core.gate import Blocked, Gate

LEAKS = ("Traceback (most recent call last)", "SQLSTATE[", "You have an error in your SQL")


def finding(title, severity, endpoint, response, fix) -> dict:
    return {
        "title": title,
        "severity": severity,
        "confidence": "medium",
        "endpoint": endpoint,
        # evidence records facts about the reply, never the body itself
        "evidence": {
            "status": response.status_code,
            "content_type": response.headers.get("content-type", ""),
            "bytes": len(response.content),
            "sha256": hashlib.sha256(response.content).hexdigest(),
        },
        "remediation": fix,
    }


def check_auth(gate: Gate, base_url: str, endpoints: list[dict]) -> dict:
    findings, passed, skipped = [], [], []
    for endpoint in endpoints:
        method, path = endpoint["method"], endpoint["path"]
        name = f"{method} {path}"
        if method != "GET" or endpoint["authentication"] != "required" or "{" in path:
            skipped.append(name)
            continue
        try:
            response = gate.send("GET", base_url.rstrip("/") + path)
        except (Blocked, httpx.HTTPError) as exc:
            skipped.append(f"{name} ({exc})")
            continue
        if any(marker in response.text for marker in LEAKS):
            fix = "Return a generic error and log the details on the server."
            findings.append(finding("Error details disclosed", "medium", name, response, fix))
        if 200 <= response.status_code < 300:
            fix = "Check the login on the server before returning any data."
            title = "Protected endpoint answered without credentials"
            findings.append(finding(title, "high", name, response, fix))
        elif response.status_code in (401, 403):
            passed.append(name)
        elif response.status_code >= 500:
            fix = "Reject requests with no credentials before reaching business logic."
            title = "Missing authentication causes a server error"
            findings.append(finding(title, "medium", name, response, fix))
        else:
            skipped.append(f"{name} (inconclusive: status {response.status_code})")
    return {"findings": findings, "passed": passed, "not_tested": skipped}
