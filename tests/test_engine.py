import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scanner import SpecError, load_spec, scan

client = TestClient(app)


def test_health():
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize(
    "security, expected",
    [
        ([], "not_required"),
        (None, "not_declared"),
        ([{}], "optional"),
        ([{"key": []}], "required"),
    ],
)
def test_auth(security, expected):
    spec = {"openapi": "3.0.3", "paths": {"/x": {"get": {"security": security}}}}
    endpoint = scan(spec)["endpoints"][0]
    assert endpoint["authentication"] == expected
    assert endpoint["requires_review"] == (expected != "required")


@pytest.mark.parametrize("raw", [b"", b"hello", b"{:"])
def test_bad_input(raw):
    with pytest.raises(SpecError):
        load_spec(raw)
