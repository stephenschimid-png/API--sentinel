"""Active authentication test against your own local lab (lab mode only)."""

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.gate import Authorization, Gate
from app.scanner import load_spec, scan
from app.testing.auth_check import check_auth

PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 9000
spec_file = sys.argv[1] if len(sys.argv) > 1 else "lab/spec.yaml"
expires = datetime.now(timezone.utc) + timedelta(hours=1)
allowed = Authorization("http", "127.0.0.1", PORT, "me", "my own local lab", expires)
endpoints = scan(load_spec(Path(spec_file).read_bytes()))["endpoints"]
print(json.dumps(check_auth(Gate([allowed]), f"http://127.0.0.1:{PORT}", endpoints), indent=2))
