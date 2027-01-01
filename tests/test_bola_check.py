from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Gate
from app.testing.bola_check import check_bola


def run(tmp_path, readers):
    """readers: which Authorization headers may read the object."""

    def reply(request):
        allowed = request.headers.get("authorization", "") in readers
        return httpx.Response(200, text="b-data") if allowed else httpx.Response(403)

    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        min_interval=0,
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(reply),
    )
    result = check_bola(gate, "http://lab.test", ["/o/2"], "aaa", "bbb")
    assert "bbb" not in (tmp_path / "audit.log").read_text()
    return tuple(len(result[key]) for key in ("findings", "passed", "not_tested"))


@pytest.mark.parametrize(
    "readers, expected",
    [
        ({"Bearer aaa", "Bearer bbb"}, (1, 0, 0)),
        ({"Bearer bbb"}, (0, 1, 0)),
        ({"", "Bearer aaa", "Bearer bbb"}, (0, 0, 1)),
        (set(), (0, 0, 1)),
    ],
)
def test_bola(tmp_path, readers, expected):
    assert run(tmp_path, readers) == expected
