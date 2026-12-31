import pytest

from app.scanner import MAX_SPEC_BYTES, SpecError, get_authentication_status, load_spec, scan


def test_load_valid_openapi_yaml():
    spec = load_spec(b"openapi: 3.0.3\ninfo:\n  title: Shop API\n  version: 1.0.0\npaths: {}")
    assert spec["openapi"] == "3.0.3"


def test_load_valid_json():
    spec = load_spec(b'{"openapi": "3.0.3", "paths": {}}')
    assert spec["openapi"] == "3.0.3"


def test_reject_empty_specification():
    with pytest.raises(SpecError):
        load_spec(b"")


def test_reject_invalid_yaml():
    with pytest.raises(SpecError):
        load_spec(b"openapi: [")


def test_reject_oversized_specification():
    with pytest.raises(SpecError):
        load_spec(b"x" * (MAX_SPEC_BYTES + 1))


def test_reject_missing_openapi_version():
    with pytest.raises(SpecError):
        load_spec(b"info: {title: Shop API}\npaths: {}")


def test_authentication_status():
    assert get_authentication_status(None) == "not_declared"
    assert get_authentication_status([]) == "not_required"
    assert get_authentication_status([{}]) == "optional"
    assert get_authentication_status([{"bearerAuth": []}]) == "required"


def test_reject_invalid_security_declaration():
    with pytest.raises(SpecError):
        get_authentication_status("bearerAuth")


def test_global_authentication_inheritance():
    spec = {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {"/products": {"get": {}}},
    }
    assert scan(spec)["endpoints"][0]["authentication"] == "required"


def test_operation_security_override():
    spec = {
        "openapi": "3.0.3",
        "security": [{"bearerAuth": []}],
        "paths": {"/products": {"get": {"security": []}}},
    }
    endpoint = scan(spec)["endpoints"][0]
    assert endpoint["authentication"] == "not_required"
    assert endpoint["requires_review"] is True


def test_scan_multiple_http_methods():
    spec = {"openapi": "3.0.3", "paths": {"/products": {"get": {}, "post": {}, "delete": {}}}}
    assert scan(spec)["total_endpoints"] == 3


def test_scan_ignores_non_http_path_properties():
    spec = {"openapi": "3.0.3", "paths": {"/products": {"parameters": [], "get": {}}}}
    assert scan(spec)["total_endpoints"] == 1


def test_scan_flags_missing_authentication_declaration():
    spec = {"openapi": "3.0.3", "paths": {"/profile": {"get": {}}}}
    endpoint = scan(spec)["endpoints"][0]
    assert endpoint["authentication"] == "not_declared"
    assert endpoint["requires_review"] is True
