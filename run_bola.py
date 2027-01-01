"""BOLA test against your own local lab. Give paths to objects owned by account B."""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

from app.core.gate import Authorization, Gate
from app.testing.bola_check import check_bola

PORT = 9000
paths = sys.argv[1:] or ["/orders/2", "/notes/2"]
token_a = os.environ.get("TOKEN_A", "token-alice")  # practice app defaults
token_b = os.environ.get("TOKEN_B", "token-bob")
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", PORT, "me", "my own local lab", expires)
result = check_bola(Gate([allowed]), f"http://127.0.0.1:{PORT}", paths, token_a, token_b)
print(json.dumps(result, indent=2))
