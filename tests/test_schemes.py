import pytest

from app.analyzers.findings import scan_with_findings
from app.analyzers.schemes import scheme_findings


@pytest.mark.parametrize(
    "scheme, title",
    [
        ({"type": "http", "scheme": "basic"}, "Basic authentication"),
        ({"type": "apiKey", "in": "query", "name": "key"}, "API key sent in the URL"),
    ],
)
def test_weak_scheme(scheme, title):
    spec = {"components": {"securitySchemes": {"a": scheme}}}
    assert [f["title"] for f in scheme_findings(spec)] == [title]


def test_safe_scheme():
    spec = {
        "security": [{"a": []}],
        "components": {"securitySchemes": {"a": {"type": "http", "scheme": "bearer"}}},
    }
    assert scheme_findings(spec) == []


def test_undefined_scheme_reaches_scan_result():
    spec = {"openapi": "3.0.3", "paths": {"/x": {"get": {"security": [{"ghost": []}]}}}}
    findings = scan_with_findings(spec)["findings"]
    assert [f["title"] for f in findings] == ["Undefined security scheme"]
