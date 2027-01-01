from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Gate
from app.testing.rate_check import check_rate_limit


@pytest.mark.parametrize(
    "status, sent, limited, found",
    [(200, 10, False, 1), (429, 1, True, 0), (500, 1, False, 0)],
)
def test_rate_limit(tmp_path, status, sent, limited, found):
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        min_interval=0,
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(lambda r: httpx.Response(status)),
    )
    result = check_rate_limit(gate, "http://lab.test", "/x", attempts=10)
    assert (result["sent"], result["limited"], len(result["findings"])) == (sent, limited, found)
