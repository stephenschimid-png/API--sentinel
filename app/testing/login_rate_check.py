"""Does repeated login with a wrong password ever get blocked or slowed?

Sends a small, capped number of requests with a wrong password, through the
gate's own safety limits. Never sends the real password.
"""

from app.core.gate import Blocked, Gate
from app.testing.auth_check import finding

MAX_ATTEMPTS = 15


def check_login_rate_limit(
    gate: Gate, login_url: str, email: str, wrong_password: str, attempts: int = 10
) -> dict:
    attempts = min(attempts, MAX_ATTEMPTS)
    result = {"endpoint": f"POST {login_url}", "sent": 0, "blocked": False, "findings": []}
    body = {"email": email, "password": wrong_password}
    for _ in range(attempts):
        try:
            response = gate.send_login_attempt(login_url, body)
        except Blocked as exc:
            return result | {"not_tested": str(exc)}
        result["sent"] += 1
        if response.status_code in (429, 423):
            return result | {"blocked": True}
    if attempts > 0:
        title = f"No login rate limit seen in {attempts} wrong-password attempts"
        fix = "Lock or slow the account after repeated failed logins, per user and address."
        item = finding(title, "medium", result["endpoint"], response, fix)
        result["findings"] = [item | {"confidence": "low"}]
    return result
