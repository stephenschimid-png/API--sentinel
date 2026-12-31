from typing import Any
from urllib.parse import urlsplit

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def server_urls(spec: dict[str, Any]) -> list[str]:
    blocks = [spec]
    paths = spec.get("paths")
    for item in paths.values() if isinstance(paths, dict) else []:
        if isinstance(item, dict):
            blocks.append(item)
            blocks += [value for value in item.values() if isinstance(value, dict)]
    urls = []
    for block in blocks:
        servers = block.get("servers")
        for server in servers if isinstance(servers, list) else []:
            if isinstance(server, dict):
                urls.append(str(server.get("url", "")))
    schemes = spec.get("schemes")  # Swagger 2
    if isinstance(schemes, list) and "http" in schemes:
        urls.append(f"http://{spec.get('host', '')}")
    return urls


def is_insecure(url: str) -> bool:
    if not url.lower().startswith("http://"):
        return False
    try:
        return urlsplit(url).hostname not in LOCAL_HOSTS
    except ValueError:
        return True


def transport_findings(spec: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {
            "title": "Server uses unencrypted HTTP",
            "severity": "high",
            "confidence": "medium",
            "endpoint": url,
            "evidence": f"The specification lists the server {url}.",
            "remediation": "Serve the API over HTTPS only and update the specification.",
        }
        for url in sorted(set(server_urls(spec)))
        if is_insecure(url)
    ]
