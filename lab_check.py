"""Send one request to your own local app through the safety gate."""

from datetime import datetime, timedelta, timezone

from app.core.gate import Authorization, Gate

expires = datetime.now(timezone.utc) + timedelta(days=1)
gate = Gate([Authorization("http", "127.0.0.1", 8000, "me", "my own local app", expires)])
print(gate.send("GET", "http://127.0.0.1:8000/health").json())
