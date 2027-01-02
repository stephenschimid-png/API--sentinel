from typing import Any

from app.analyzers.secrets import secret_findings
from app.analyzers.transport import transport_findings

ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")


def as_dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def finding(title: str, severity: str, name: str, evidence: str, fix: str) -> dict[str, str]:
    return {
        "title": title,
        "severity": severity,
        "confidence": "medium",
        "endpoint": f"security scheme '{name}'",
        "evidence": evidence,
        "remediation": fix,
    }


def used_schemes(spec: dict[str, Any]) -> set[str]:
    requirements = [spec.get("security")]
    for item in as_dict(spec.get("paths")).values():
        requirements += [as_dict(as_dict(item).get(m)).get("security") for m in METHODS]
    return {
        str(name)
        for security in requirements
        if isinstance(security, list)
        for requirement in security
        for name in as_dict(requirement)
    }


def scheme_findings(spec: dict[str, Any]) -> list[dict[str, str]]:
    defined = as_dict(as_dict(spec.get("components")).get("securitySchemes"))
    defined = defined or as_dict(spec.get("securityDefinitions"))  # Swagger 2
    findings = []
    for name, value in defined.items():
        scheme = as_dict(value)
        kind = scheme.get("type")
        if kind == "basic" or (kind == "http" and str(scheme.get("scheme")).lower() == "basic"):
            findings.append(
                finding(
                    "Basic authentication",
                    "medium",
                    name,
                    "The scheme sends a username and password with each request.",
                    "Use short-lived tokens, and only ever over HTTPS.",
                )
            )
        if kind == "apiKey" and scheme.get("in") == "query":
            findings.append(
                finding(
                    "API key sent in the URL",
                    "medium",
                    name,
                    "The scheme puts the key in the query string, which is often logged.",
                    "Send the key in a request header.",
                )
            )
    for name in sorted(used_schemes(spec) - {str(key) for key in defined}):
        findings.append(
            finding(
                "Undefined security scheme",
                "medium",
                name,
                "The scheme is required somewhere but never defined.",
                "Define it, or correct the name.",
            )
        )
    return findings


def add_scheme_findings(spec: dict[str, Any], findings: list[dict]) -> list[dict]:
    return sorted(
        findings + scheme_findings(spec) + transport_findings(spec) + secret_findings(spec),
        key=lambda f: ORDER[f["severity"]],
    )
