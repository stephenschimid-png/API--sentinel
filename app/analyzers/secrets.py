from typing import Any

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
SECRET_NAMES = {
    "password",
    "passwd",
    "pwd",
    "pin",
    "secret",
    "clientsecret",
    "token",
    "accesstoken",
    "refreshtoken",
    "apikey",
}


def resolve(spec: dict[str, Any], parameter: Any) -> dict:
    """Follow a local reference such as #/components/parameters/Name."""
    if not isinstance(parameter, dict):
        return {}
    ref = parameter.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return parameter
    target: Any = spec
    for part in ref[2:].split("/"):
        target = target.get(part) if isinstance(target, dict) else None
    return target if isinstance(target, dict) else {}


def secret_findings(spec: dict[str, Any]) -> list[dict[str, str]]:
    findings = []
    paths = spec.get("paths")
    for path, item in paths.items() if isinstance(paths, dict) else []:
        if not isinstance(item, dict):
            continue
        for method in METHODS:
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            names = set()
            for block in (item, operation):
                parameters = block.get("parameters")
                for raw in parameters if isinstance(parameters, list) else []:
                    parameter = resolve(spec, raw)
                    name = str(parameter.get("name", ""))
                    plain = name.lower().replace("-", "").replace("_", "")
                    if parameter.get("in") == "query" and plain in SECRET_NAMES:
                        names.add(name)
            for name in sorted(names):
                findings.append(
                    {
                        "title": "Secret passed in the URL",
                        "severity": "medium",
                        "confidence": "medium",
                        "endpoint": f"{method.upper()} {path}",
                        "evidence": f"Query parameter '{name}' looks like a secret.",
                        "remediation": "Send it in a header or request body over HTTPS.",
                    }
                )
    return findings
