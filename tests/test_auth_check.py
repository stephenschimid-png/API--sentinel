from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Gate
from app.testing.auth_check import check_auth


def run(tmp_path, status, body="", method="GET", path="/x"):
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    gate = Gate(
        [Authorization("http", "lab.test", 80, "me", "my lab", expires)],
        min_interval=0,
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: ["127.0.0.1"],
        transport=httpx.MockTransport(lambda r: httpx.Response(status, text=body)),
    )
    endpoint = {"method": method, "path": path, "authentication": "required"}
    return check_auth(gate, "http://lab.test", [endpoint])


@pytest.mark.parametrize("status, found, passed", [(200, 1, 0), (401, 0, 1), (500, 1, 0)])
def test_status(tmp_path, status, found, passed):
    result = run(tmp_path, status)
    assert (len(result["findings"]), len(result["passed"])) == (found, passed)


def test_error_disclosure(tmp_path):
    result = run(tmp_path, 500, "Traceback (most recent call last): secret")
    assert result["findings"][0]["title"] == "Error details disclosed"
    assert "secret" not in str(result)


@pytest.mark.parametrize("method, path", [("POST", "/x"), ("GET", "/x/{id}")])
def test_unsafe_or_incomplete_is_not_sent(tmp_path, method, path):
    result = run(tmp_path, 200, method=method, path=path)
    assert result["findings"] == [] and len(result["not_tested"]) == 1


def test_server_error_without_credentials_is_flagged(tmp_path):
    result = run(tmp_path, 500, "Internal Server Error")
    assert result["findings"][0]["title"] == "Missing authentication causes a server error"
    assert result["findings"][0]["severity"] == "medium"
