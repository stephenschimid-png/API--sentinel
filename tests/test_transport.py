import pytest

from app.analyzers.findings import scan_with_findings
from app.analyzers.transport import transport_findings


@pytest.mark.parametrize(
    "spec, count",
    [
        ({"servers": [{"url": "http://api.example.com"}]}, 1),
        ({"servers": [{"url": "https://api.example.com"}]}, 0),
        ({"servers": [{"url": "http://localhost:8000"}]}, 0),
        ({"swagger": "2.0", "schemes": ["http"], "host": "api.example.com"}, 1),
    ],
)
def test_transport(spec, count):
    assert len(transport_findings(spec)) == count


def test_http_server_reaches_scan_result():
    spec = {"openapi": "3.0.3", "servers": [{"url": "http://api.example.com"}], "paths": {}}
    findings = scan_with_findings(spec)["findings"]
    assert [f["severity"] for f in findings] == ["high"]
