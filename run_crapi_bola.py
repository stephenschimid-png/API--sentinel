import json
from datetime import datetime, timedelta, timezone
from getpass import getpass
from pathlib import Path

import httpx

from app.core.gate import Authorization, Gate
from app.testing.bola_check import check_bola

BASE = "http://127.0.0.1:8888"


def login(who):
    body = {"email": input(f"{who} email: "), "password": getpass(f"{who} password: ")}
    reply = httpx.post(f"{BASE}/identity/api/auth/login", json=body, trust_env=False)
    token = reply.json().get("token")
    if not token:
        raise SystemExit(f"{who} login failed (status {reply.status_code})")
    return token


alice, bob = login("Alice"), login("Bob")

expires = datetime.now(timezone.utc) + timedelta(hours=1)

gate = Gate([Authorization("http", "127.0.0.1", 8888, "me", "my own local crAPI", expires)])

cars = gate.send(
    "GET", f"{BASE}/identity/api/v2/vehicle/vehicles", {"Authorization": f"Bearer {bob}"}
).json()

if not cars:
    raise SystemExit("Bob has no vehicle. Add it in crAPI first.")

path = f"/identity/api/v2/vehicle/{cars[0]['uuid']}/location"

result = check_bola(gate, BASE, [path], alice, bob)

output = Path("evidence/stage4/bola-results.json")
output.write_text(json.dumps(result, indent=2) + "\n")

print(json.dumps(result, indent=2))
print(f"\nEvidence saved: {output}")
