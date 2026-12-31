
from typing import Any

import yaml


MAX_SPEC_BYTES = 2 * 1024 * 1024

HTTP_METHODS = {
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "options",
    "head",
    "trace",
}


class SpecError(ValueError):
    """Raised when an API specification is invalid or unsupported."""


def load_spec(raw: bytes) -> dict[str, Any]:
    """
    Safely parse an OpenAPI or Swagger specification.

    JSON is also supported because JSON is valid YAML.
    """

    if not isinstance(raw, bytes):
        raise SpecError("The specification must be provided as bytes.")

    if not raw:
        raise SpecError("The uploaded specification is empty.")

    if len(raw) > MAX_SPEC_BYTES:
        raise SpecError("Specification exceeds the 2 MB size limit.")

    try:
        content = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SpecError("Specification must use UTF-8 encoding.") from exc

    try:
        spec = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise SpecError("Invalid YAML or JSON specification.") from exc

    if not isinstance(spec, dict):
        raise SpecError("Specification root must be an object.")

    if not spec.get("openapi") and not spec.get("swagger"):
        raise SpecError(
            "Specification does not identify an OpenAPI or Swagger version."
        )

    paths = spec.get("paths")

    if not isinstance(paths, dict):
        raise SpecError("Specification must contain a valid paths object.")

    return spec


def get_authentication_status(
    security: Any,
) -> str:
    """
    Interpret an OpenAPI security requirement.

    This describes what the specification declares.
    It does not verify actual API enforcement.
    """

    if security is None:
        return "not_declared"

    if not isinstance(security, list):
        raise SpecError("Security requirements must be a list.")

    if not security:
        return "not_required"

    for requirement in security:
        if not isinstance(requirement, dict):
            raise SpecError(
                "Each security requirement must be an object."
            )

        if not requirement:
            return "optional"

    return "required"


def scan(spec: dict[str, Any]) -> dict[str, Any]:
    """
    Extract API endpoints and their declared authentication settings.
    """

    if not isinstance(spec, dict):
        raise SpecError("Specification must be an object.")

    paths = spec.get("paths")

    if not isinstance(paths, dict):
        raise SpecError("Specification must contain a valid paths object.")

    endpoints = []
    skipped_paths = []

    for path, path_item in paths.items():

        if not isinstance(path, str):
            skipped_paths.append(str(path))
            continue

        if path.startswith("x-"):
            continue

        if not isinstance(path_item, dict):
            skipped_paths.append(path)
            continue

        for method, operation in path_item.items():

            method_lower = str(method).lower()

            if method_lower not in HTTP_METHODS:
                continue

            if not isinstance(operation, dict):
                skipped_paths.append(path)
                continue

            # Operation-level security overrides global security.
            # An explicitly empty list means authentication is not required.
            if "security" in operation:
                security = operation["security"]
            else:
                security = spec.get("security")

            authentication = get_authentication_status(security)

            endpoints.append(
                {
                    "method": method_lower.upper(),
                    "path": path,
                    "summary": operation.get("summary", ""),
                    "authentication": authentication,
                    "requires_review": authentication != "required",
                }
            )

    return {
        "total_endpoints": len(endpoints),
        "endpoints": endpoints,
        "skipped_paths": skipped_paths,
        "disclaimer": (
            "Authentication status reflects the API specification only. "
            "It does not confirm whether the live API enforces authentication."
        ),
    }
