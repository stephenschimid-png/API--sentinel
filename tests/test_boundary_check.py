from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Gate
from app.testing.boundary_check import check_boundary


@pytest.mark.parametrize("user_status, found", [(200, 1), (403, 0)])
def test_boundary(tmp_path, user_status, found):
    def reply(request):
        token = request.headers.get("authorization", "")
        status = {"Bearer admin": 200, "Bearer user": user_status}.get(token, 401)
        return httpx.Response(status, text="admin-data" if status == 200 else "no")

    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        min_interval=0,
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(reply),
    )
    result = check_boundary(gate, "http://lab.test", ["/admin"], "user", "admin")
    assert len(result["findings"]) == found
