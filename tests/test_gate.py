import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.core.gate import Authorization, Blocked, Gate, ip_allowed

URL = "http://lab.test:8000/health"


def approval(days=1, token=""):
    expires = datetime.now(timezone.utc) + timedelta(days=days)
    return Authorization("http", "lab.test", 8000, "me", "my own lab", expires, token)


def make_gate(tmp_path, reply=None, address="127.0.0.1", approved=None, **options):
    reply = reply or (lambda request: httpx.Response(200, text="ok"))
    options.setdefault("min_interval", 0)
    return Gate(
        [approved or approval()],
        audit_file=str(tmp_path / "audit.log"),
        stop_file=str(tmp_path / "STOP"),
        resolver=lambda host, port: [address],
        transport=httpx.MockTransport(reply),
        **options,
    )


@pytest.mark.parametrize(
    "address, mode, allowed",
    [
        ("127.0.0.1", "lab", True),
        ("8.8.8.8", "lab", False),
        ("8.8.8.8", "hosted", True),
        ("10.0.0.5", "hosted", False),
        ("::ffff:127.0.0.1", "hosted", False),
        ("169.254.169.254", "lab", False),
    ],
)
def test_ip_rules(address, mode, allowed):
    assert ip_allowed(address, mode) is allowed


def test_allowed_request_is_pinned_and_logged_without_secrets(tmp_path):
    seen = []
    gate = make_gate(tmp_path, lambda r: seen.append(r) or httpx.Response(200))
    gate.send("GET", URL + "?token=hunter2")
    assert seen[0].url.host == "127.0.0.1"
    assert seen[0].headers["host"] == "lab.test:8000"
    log = (tmp_path / "audit.log").read_text()
    assert "hunter2" not in log
    assert json.loads(log)["outcome"] == "status 200"


@pytest.mark.parametrize(
    "method, url, options",
    [
        ("GET", "http://other.test:8000/", {}),
        ("GET", "http://lab.test:9000/", {}),
        ("DELETE", URL, {}),
        ("GET", URL, {"address": "8.8.8.8"}),
        ("GET", URL, {"approved": approval(days=-1)}),
        ("GET", URL, {"max_requests": 0}),
        ("GET", URL, {"max_seconds": 0}),
    ],
)
def test_blocked(tmp_path, method, url, options):
    with pytest.raises(Blocked):
        make_gate(tmp_path, **options).send(method, url)
    assert "blocked" in (tmp_path / "audit.log").read_text()


def test_stop_button_and_stop_file(tmp_path):
    gate = make_gate(tmp_path)
    (tmp_path / "STOP").touch()
    with pytest.raises(Blocked):
        gate.send("GET", URL)
    (tmp_path / "STOP").unlink()
    gate.stop()
    with pytest.raises(Blocked):
        gate.send("GET", URL)


def test_redirect_is_not_followed(tmp_path):
    away = {"location": "http://evil.test/"}
    gate = make_gate(tmp_path, lambda r: httpx.Response(302, headers=away))
    assert gate.send("GET", URL).status_code == 302
    assert gate.sent == 1


def test_hosted_needs_ownership_proof(tmp_path):
    gate = make_gate(
        tmp_path,
        lambda r: httpx.Response(200, text="abc123"),
        address="8.8.8.8",
        approved=approval(token="abc123"),
        mode="hosted",
    )
    with pytest.raises(Blocked):
        gate.send("GET", URL)
    gate.verify_ownership("http://lab.test:8000")
    assert gate.send("GET", URL).status_code == 200


def test_budget_allows_exactly_that_many(tmp_path):
    gate = make_gate(tmp_path, max_requests=1)
    assert gate.send("GET", URL).status_code == 200
    with pytest.raises(Blocked):
        gate.send("GET", URL)
