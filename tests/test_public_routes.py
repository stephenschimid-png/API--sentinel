import pytest

from app.analyzers.findings import scan_with_findings


@pytest.mark.parametrize(
    "path, severity",
    [
        ("/auth/login", "info"),
        ("/auth/signup", "info"),
        ("/auth/v3/check-otp", "info"),
        ("/payments", "high"),
        ("/login/users", "high"),
    ],
)
def test_public_routes(path, severity):
    spec = {"openapi": "3.0.3", "paths": {path: {"post": {"security": []}}}}
    assert [f["severity"] for f in scan_with_findings(spec)["findings"]] == [severity]
