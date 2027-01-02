from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Gate
from app.testing.login_rate_check import check_login_rate_limit


@pytest.mark.parametrize("status, sent, blocked, found", [(401, 5, False, 1), (429, 1, True, 0)])
def test_login_rate(tmp_path, status, sent, blocked, found):
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        min_interval=0,
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(lambda r: httpx.Response(status)),
    )
    result = check_login_rate_limit(gate, "http://lab.test/login", "a@b.com", "wrong", attempts=5)
    assert (result["sent"], result["blocked"], len(result["findings"])) == (sent, blocked, found)
    log = (tmp_path / "audit.log").read_text()
    assert "wrong" not in log


def test_plain_send_still_rejects_post(tmp_path):
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(lambda r: httpx.Response(200)),
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
    )
    from app.core.gate import Blocked

    with pytest.raises(Blocked):
        gate.send("POST", "http://lab.test/x")
