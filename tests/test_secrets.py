import pytest

from app.analyzers.findings import scan_with_findings
from app.analyzers.secrets import secret_findings


def make_spec(parameter):
    return {"openapi": "3.0.3", "paths": {"/x": {"get": {"parameters": [parameter]}}}}


@pytest.mark.parametrize(
    "name, location, count",
    [("password", "query", 1), ("token", "header", 0), ("page", "query", 0)],
)
def test_secret_parameter(name, location, count):
    assert len(secret_findings(make_spec({"name": name, "in": location}))) == count


def test_referenced_parameter():
    spec = make_spec({"$ref": "#/components/parameters/Key"})
    spec["components"] = {"parameters": {"Key": {"name": "api_key", "in": "query"}}}
    assert len(secret_findings(spec)) == 1


def test_secret_reaches_scan_result():
    findings = scan_with_findings(make_spec({"name": "access_token", "in": "query"}))["findings"]
    assert "Secret passed in the URL" in [f["title"] for f in findings]
