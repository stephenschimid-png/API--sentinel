import pytest

from app.analyzers.findings import auth_findings


@pytest.mark.parametrize(
    "method, status, severity",
    [
        ("GET", "not_declared", "medium"),
        ("GET", "not_required", "medium"),
        ("GET", "optional", "low"),
        ("POST", "not_required", "high"),
    ],
)
def test_finding_severity(method, status, severity):
    findings = auth_findings([{"method": method, "path": "/x", "authentication": status}])
    assert findings[0]["severity"] == severity
    assert findings[0]["endpoint"] == f"{method} /x"


def test_required_auth_has_no_finding():
    endpoint = {"method": "POST", "path": "/x", "authentication": "required"}
    assert auth_findings([endpoint]) == []
