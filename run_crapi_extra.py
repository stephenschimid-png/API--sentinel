"""More real-bug checks against local crAPI: BOLA on another object type,
and whether the login endpoint ever rate-limits a wrong password.

Usage:
  python run_crapi_extra.py bola /path/to/object/123
  python run_crapi_extra.py login-rate alice@example.com
"""

import json
import sys
from datetime import datetime, timedelta, timezone
from getpass import getpass

import httpx

from app.core.gate import Authorization, Gate
from app.testing.bola_check import check_bola
from app.testing.login_rate_check import check_login_rate_limit

BASE = "http://127.0.0.1:8888"


def login(who):
    body = {"email": input(f"{who} email: "), "password": getpass(f"{who} password: ")}
    reply = httpx.post(f"{BASE}/identity/api/auth/login", json=body, trust_env=False)
    token = reply.json().get("token")
    if not token:
        raise SystemExit(f"{who} login failed (status {reply.status_code})")
    return token


def gate():
    expires = datetime.now(timezone.utc) + timedelta(hours=1)
    return Gate([Authorization("http", "127.0.0.1", 8888, "me", "my own local crAPI", expires)])


def run_bola(path):
    alice, bob = login("Alice (the reader we're testing)"), login("Bob (the object's owner)")
    print(json.dumps(check_bola(gate(), BASE, [path], alice, bob), indent=2))


def run_login_rate(email):
    result = check_login_rate_limit(
        gate(), f"{BASE}/identity/api/auth/login", email, "WrongPass123!not-real"
    )
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "bola" and len(sys.argv) > 2:
        run_bola(sys.argv[2])
    elif mode == "login-rate" and len(sys.argv) > 2:
        run_login_rate(sys.argv[2])
    else:
        print(__doc__)
