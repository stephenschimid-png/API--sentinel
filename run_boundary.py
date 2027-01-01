"""Boundary test against your own local lab. Give paths that only admins may read."""

import json
import os
import sys
from datetime import datetime, timedelta, timezone

from app.core.gate import Authorization, Gate
from app.testing.boundary_check import check_boundary

PORT = 9000
paths = sys.argv[1:] or ["/admin/users", "/admin/settings"]
user = os.environ.get("TOKEN_A", "token-alice")  # practice app defaults
admin = os.environ.get("TOKEN_ADMIN", "token-admin")
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", PORT, "me", "my own local lab", expires)
result = check_boundary(Gate([allowed]), f"http://127.0.0.1:{PORT}", paths, user, admin)
print(json.dumps(result, indent=2))
