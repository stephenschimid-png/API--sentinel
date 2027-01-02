"""Stage 3A: every active request must pass through Gate.send()."""

import ipaddress
import json
import socket
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
LOGIN_METHODS = {"POST"}  # allowed only via send_login_attempt, never send()
MAX_BODY = 1024 * 1024
PROOF_PATH = "/.well-known/api-sentinel.txt"


class Blocked(Exception):
    """A safety gate refused the request."""


@dataclass(frozen=True)
class Authorization:
    scheme: str
    host: str
    port: int
    approved_by: str
    evidence: str  # where the written permission is kept
    expires: datetime  # must include a time zone
    token: str = ""  # ownership proof, needed in hosted mode


def resolve(host: str, port: int) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]


def ip_allowed(address: str, mode: str) -> bool:
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return False
    if mode == "lab":  # lab mode can never reach the public internet
        return ip.is_loopback or ip.is_private
    return ip.is_global


class Gate:
    def __init__(
        self,
        allowlist: list[Authorization],
        mode: str = "lab",
        max_requests: int = 50,
        min_interval: float = 0.5,
        timeout: float = 5.0,
        max_seconds: float = 120.0,
        audit_file: str = "audit.log",
        stop_file: str = "STOP",
        resolver=resolve,
        transport: httpx.BaseTransport | None = None,
    ):
        if mode not in {"lab", "hosted"}:
            raise ValueError("mode must be 'lab' or 'hosted'")
        self.allowed = {(a.scheme, a.host.lower(), a.port): a for a in allowlist}
        self.mode, self.max_requests, self.min_interval = mode, max_requests, min_interval
        self.timeout, self.deadline = timeout, time.monotonic() + max_seconds
        self.audit_file, self.stop_file = Path(audit_file), Path(stop_file)
        self.resolver, self.transport = resolver, transport
        self.sent, self.last = 0, 0.0
        self.verified: set = set()
        self.stopped = threading.Event()
        self.lock = threading.Lock()  # one request at a time

    def stop(self) -> None:
        self.stopped.set()

    def audit(self, method: str, url: httpx.URL, outcome: str) -> None:
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "method": method,
            # no query string, headers or bodies: they may hold secrets
            "target": f"{url.scheme}://{url.host}:{url.port or ''}{url.path}",
            "outcome": outcome,
        }
        with self.audit_file.open("a") as log:
            log.write(json.dumps(entry) + "\n")

    def check_running(self) -> None:
        if self.stopped.is_set() or self.stop_file.exists():
            raise Blocked("stopped by user")
        if time.monotonic() >= self.deadline:
            raise Blocked("scan time limit reached")

    def check_limits(self) -> None:
        self.check_running()
        if self.sent >= self.max_requests:
            raise Blocked("request budget used up")

    def authorize(self, url: httpx.URL) -> tuple[Authorization, str]:
        port = url.port or {"http": 80, "https": 443}.get(url.scheme)
        auth = self.allowed.get((url.scheme, url.host.lower(), port))
        if auth is None or url.userinfo:
            raise Blocked("target is not on the allowlist")
        if not (auth.approved_by and auth.evidence):
            raise Blocked("no recorded permission")
        if datetime.now(timezone.utc) >= auth.expires:
            raise Blocked("permission has expired")
        try:
            addresses = self.resolver(url.host, port)
        except OSError as exc:
            raise Blocked("DNS lookup failed") from exc
        if not addresses or not all(ip_allowed(a, self.mode) for a in addresses):
            raise Blocked("address is not permitted in this mode")
        return auth, addresses[0]

    def send(self, method: str, url: str, headers: dict | None = None) -> httpx.Response:
        return self._send(method.upper(), httpx.URL(url), headers, proving=False)

    def send_login_attempt(self, url: str, json: dict) -> httpx.Response:
        """POST to a login-style endpoint only. For rate-limit testing: wrong
        credentials only, never anything that could succeed in changing state."""
        return self._send("POST", httpx.URL(url), None, proving=False, body=json)

    def verify_ownership(self, base_url: str) -> None:
        url = httpx.URL(base_url).copy_with(path=PROOF_PATH, query=None)
        response = self._send("GET", url, None, proving=True)
        auth, _ = self.authorize(url)
        if response.status_code != 200 or not auth.token or response.text.strip() != auth.token:
            raise Blocked("ownership proof not found")
        self.verified.add((auth.scheme, auth.host, auth.port))

    def _send(self, method, url, headers, proving, body=None) -> httpx.Response:
        with self.lock:
            try:
                if method not in SAFE_METHODS and not (
                    method in LOGIN_METHODS and body is not None
                ):
                    raise Blocked("only GET, HEAD and OPTIONS are allowed for now")
                self.check_limits()
                auth, address = self.authorize(url)
                key = (auth.scheme, auth.host, auth.port)
                if self.mode == "hosted" and not proving and key not in self.verified:
                    raise Blocked("domain ownership is not verified")
                self.stopped.wait(max(0.0, self.last + self.min_interval - time.monotonic()))
                self.check_limits()
                response = self._request(method, url, address, headers, body)
            except Blocked as exc:
                self.audit(method, url, f"blocked: {exc}")
                raise
            except httpx.HTTPError as exc:
                self.audit(method, url, f"error: {type(exc).__name__}")
                raise
            self.audit(method, url, f"status {response.status_code}")
            return response

    def _request(self, method, url, address, headers, body=None) -> httpx.Response:
        self.sent += 1
        self.last = time.monotonic()
        headers = {k: v for k, v in (headers or {}).items() if k.lower() != "host"}
        headers["Host"] = url.netloc.decode()
        headers["Accept-Encoding"] = "identity"
        # Connect to the address we checked, so DNS cannot change in between.
        # Redirects are never followed and proxy settings are ignored.
        with httpx.Client(
            timeout=self.timeout,
            follow_redirects=False,
            trust_env=False,
            transport=self.transport,
        ) as client:
            with client.stream(
                method,
                url.copy_with(host=address),
                headers=headers,
                json=body,
                extensions={"sni_hostname": url.host},
            ) as reply:
                body = b""
                for chunk in reply.iter_bytes():
                    body += chunk
                    self.check_running()
                    if len(body) > MAX_BODY:
                        raise Blocked("response is too large")
                kept = reply.headers.copy()
                kept.pop("content-encoding", None)  # the body is already decoded
                return httpx.Response(reply.status_code, headers=kept, content=body)
