"""Response checks against your own local lab."""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

from app.core.gate import Authorization, Gate
from app.testing.response_check import check_responses

PORT = 9000
paths = sys.argv[1:] or ["/profile", "/invoices", "/debug"]
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", PORT, "me", "my own local lab", expires)
token = os.environ.get("TOKEN_A", "token-alice")
result = check_responses(Gate([allowed]), f"http://127.0.0.1:{PORT}", paths, token)
print(json.dumps(result, indent=2))
