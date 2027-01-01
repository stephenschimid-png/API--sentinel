"""Passive checks on the replies to safe GET requests, sent through the gate."""

import re

import httpx

from app.core.gate import Blocked, Gate
from app.testing.auth_check import LEAKS, finding


def problems(response: httpx.Response, https: bool) -> list[tuple[str, str, str]]:
    headers, found = response.headers, []
    if headers.get("x-content-type-options", "").lower() != "nosniff":
        found.append(("Missing nosniff header", "low", "Send X-Content-Type-Options: nosniff."))
    if https and "strict-transport-security" not in headers:
        found.append(("Missing HSTS header", "low", "Send Strict-Transport-Security."))
    software = f"{headers.get('server', '')} {headers.get('x-powered-by', '')}"
    if re.search(r"/\d", software):
        found.append(("Software version disclosed", "low", "Remove versions from headers."))
    origin = headers.get("access-control-allow-origin")
    if origin == "*" and headers.get("access-control-allow-credentials") == "true":
        found.append(("Unsafe CORS settings", "medium", "Allow only named, trusted origins."))
    if any(marker in response.text for marker in LEAKS):
        found.append(("Error details disclosed", "medium", "Return a generic error message."))
    return found


def check_responses(gate: Gate, base_url: str, paths: list[str], token: str = "") -> dict:
    findings, checked, skipped = {}, [], []
    headers = {"Authorization": f"Bearer {token}"} if token else None
    for path in paths:
        name = f"GET {path}"
        try:
            response = gate.send("GET", base_url.rstrip("/") + path, headers)
        except (Blocked, httpx.HTTPError) as exc:
            skipped.append(f"{name} ({exc})")
            continue
        checked.append(name)
        for title, severity, fix in problems(response, base_url.startswith("https://")):
            if title in findings:  # one finding per problem, listing where it was seen
                findings[title]["also_seen_on"].append(name)
            else:
                item = finding(title, severity, name, response, fix)
                findings[title] = item | {"also_seen_on": []}
    return {"findings": list(findings.values()), "checked": checked, "not_tested": skipped}
