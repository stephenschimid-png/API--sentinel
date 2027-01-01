"""Send a small, capped series of GET requests and watch for rate limiting."""

import httpx

from app.core.gate import Blocked, Gate
from app.testing.auth_check import finding

MAX_ATTEMPTS = 30


def check_rate_limit(
    gate: Gate, base_url: str, path: str, attempts: int = 20, token: str = ""
) -> dict:
    attempts = min(attempts, MAX_ATTEMPTS)
    headers = {"Authorization": f"Bearer {token}"} if token else None
    result = {"endpoint": f"GET {path}", "sent": 0, "limited": False, "findings": []}
    for _ in range(attempts):
        try:
            response = gate.send("GET", base_url.rstrip("/") + path, headers)
        except (Blocked, httpx.HTTPError) as exc:
            return result | {"not_tested": str(exc)}
        result["sent"] += 1
        if response.status_code == 429:
            return result | {"limited": True}
        if not 200 <= response.status_code < 300:
            return result | {"not_tested": f"stopped at status {response.status_code}"}
    if attempts > 0:
        title = f"No rate limit seen in {attempts} requests"
        fix = "Limit requests per user and address, and answer 429 when exceeded."
        item = finding(title, "low", result["endpoint"], response, fix)
        result["findings"] = [item | {"confidence": "low"}]
    return result
