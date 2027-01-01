"""BOLA/IDOR: can account A read an object that belongs to account B?"""

import httpx

from app.core.gate import Blocked, Gate
from app.testing.auth_check import finding


def check_bola(gate: Gate, base_url: str, b_objects: list[str], token_a: str, token_b: str) -> dict:
    findings, passed, skipped = [], [], []

    def get(path: str, token: str = "") -> httpx.Response:
        headers = {"Authorization": f"Bearer {token}"} if token else None
        return gate.send("GET", base_url.rstrip("/") + path, headers)

    for path in b_objects:
        name = f"GET {path}"
        try:
            owner = get(path, token_b)
            if owner.status_code != 200 or not owner.content:
                skipped.append(f"{name} (owner could not read it: {owner.status_code})")
                continue
            anonymous = get(path)
            if anonymous.status_code == 200 and anonymous.content == owner.content:
                skipped.append(f"{name} (readable without login: check if meant to be public)")
                continue
            other = get(path, token_a)
        except (Blocked, httpx.HTTPError) as exc:
            skipped.append(f"{name} ({exc})")
            continue
        if other.status_code == 200 and other.content == owner.content:
            fix = "Check on the server that the logged-in user owns the object."
            title = "Another user's object can be read (BOLA/IDOR)"
            findings.append(finding(title, "high", name, other, fix))
        elif other.status_code in (401, 403, 404):
            passed.append(name)
        else:
            skipped.append(f"{name} (inconclusive: status {other.status_code}, check by hand)")
    return {"findings": findings, "passed": passed, "not_tested": skipped}
