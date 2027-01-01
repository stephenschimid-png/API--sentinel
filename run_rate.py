"""Rate-limit check against your own local lab."""

import json
import sys
from datetime import datetime, timedelta, timezone

from app.core.gate import Authorization, Gate
from app.testing.rate_check import check_rate_limit

PORT = 9000
paths = sys.argv[1:] or ["/invoices", "/limited"]
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", PORT, "me", "my own local lab", expires)
for path in paths:
    gate = Gate([allowed], max_requests=20, min_interval=0.1)
    print(json.dumps(check_rate_limit(gate, f"http://127.0.0.1:{PORT}", path), indent=2))
