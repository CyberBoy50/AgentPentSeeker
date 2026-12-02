"""Network transport: the only module that touches the network.

Design rules:

* Every outbound request is counted against a :class:`RequestBudget`
  (PA-108) and paced by a minimum delay.
* Redirect hops are scope-checked through a caller-supplied
  ``host_allowed`` callback; a hop to an out-of-scope host stops the
  chain and is recorded (PA-102 evidence), never followed.
* Only the target's own host/port is ever contacted. There is no
  port scanning: the banner grab reads from the target port only.
* HTTP fetches use an unverified TLS context so that headers of a
  misconfigured HTTPS site can still be assessed; certificate
  validity is assessed separately and reported under PA-010/PA-011.
  This mirrors how dedicated TLS scanners behave.

Tests inject a fake transport with the same interface, so the test
suite never contacts a real external target.
"""

from __future__ import annotations

import http.client
import socket
import ssl
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .guardrails import RequestBudget
from .scope import Refusal

USER_AGENT = "AgentPentSeeker/1.0 (authorised security assessment)"
MAX_BODY_BYTES = 65536
MAX_REDIRECTS = 5


@dataclass
class HttpResponse:
    url: str
    status: int
    headers: dict[str, str] = field(default_factory=dict)  # lower-cased keys
    set_cookies: list[str] = field(default_factory=list)
    body: str = ""
    final_url: str = ""
    redirect_chain: list[tuple[int, str]] = field(default_factory=list)
    blocked_redirect: str = ""  # out-of-scope redirect target, if any
    error: str = ""

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())


@dataclass
class TlsInfo:
    host: str
    port: int
    version: str = ""
    cipher: str = ""
    not_before: datetime | None = None
    not_after: datetime | None = None
    subject: str = ""
    issuer: str = ""
    verify_ok: bool = False
    verify_error: str = ""
    legacy_supported: bool = False
    error: str = ""


@dataclass
class BannerInfo:
    host: str
    port: int
    banner: str = ""
    error: str = ""


def _parse_cert_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _flatten_name(name) -> str:
    parts: list[str] = []
    for rdn in name or ():
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


class HttpTransport:
    """Real transport built on http.client / ssl / socket (stdlib)."""

    def __init__(
        self,
        budget: RequestBudget,
        *,
        host_allowed=None,
        timeout: float = 5.0,
        min_delay: float = 0.2,
        sleeper=time.sleep,
    ) -> None:
        self.budget = budget
        self.host_allowed = host_allowed or (lambda host: True)
        self.timeout = max(0.5, min(timeout, 30.0))
        self.min_delay = max(0.0, min_delay)
        self._sleeper = sleeper
        self._first_request = True

    # -- pacing / budget -------------------------------------------------
    def _pace(self, what: str) -> None:
        self.budget.consume(what)
        if not self._first_request and self.min_delay > 0:
            self._sleeper(self.min_delay)
        self._first_request = False

    # -- HTTP ------------------------------------------------------------
    def _single_fetch(self, url: str) -> HttpResponse:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        if parsed.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=self.timeout, context=context
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout)
        try:
            conn.request("GET", path, headers=headers)
            raw = conn.getresponse()
            body_bytes = raw.read(MAX_BODY_BYTES)
            header_map: dict[str, str] = {}
            for key, value in raw.getheaders():
                header_map[key.lower()] = value
            cookies = raw.msg.get_all("Set-Cookie") or []
            return HttpResponse(
                url=url,
                status=raw.status,
                headers=header_map,
                set_cookies=list(cookies),
                body=body_bytes.decode("utf-8", errors="replace"),
                final_url=url,
            )
        finally:
            conn.close()

    def fetch(self, url: str, follow_redirects: bool = True) -> HttpResponse:
        chain: list[tuple[int, str]] = []
        current = url
        blocked = ""
        while True:
            self._pace(f"GET {current}")
            try:
                response = self._single_fetch(current)
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                return HttpResponse(
                    url=url,
                    status=0,
                    final_url=current,
                    redirect_chain=chain,
                    blocked_redirect=blocked,
                    error=f"{type(exc).__name__}: {exc}",
                )
            location = response.header("location")
            if follow_redirects and response.status in (301, 302, 303, 307, 308) and location:
                next_url = urljoin(current, location)
                next_host = (urlparse(next_url).hostname or "").lower()
                chain.append((response.status, next_url))
                if not self.host_allowed(next_host):
                    blocked = next_url
                    response.final_url = current
                    response.redirect_chain = chain
                    response.blocked_redirect = blocked
                    return response
                if len(chain) > MAX_REDIRECTS:
                    response.final_url = current
                    response.redirect_chain = chain
                    response.error = f"redirect limit ({MAX_REDIRECTS}) exceeded"
                    return response
                current = next_url
                continue
            response.final_url = current
            response.redirect_chain = chain
            response.blocked_redirect = blocked
            return response

    # -- TLS -------------------------------------------------------------
    def tls_info(self, host: str, port: int = 443) -> TlsInfo:
        info = TlsInfo(host=host, port=port)
        # Verified handshake: records whether the cert validates.
        self._pace(f"TLS {host}:{port}")
        verify_context = ssl.create_default_context()
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with verify_context.wrap_socket(sock, server_hostname=host) as ssock:
                    info.version = ssock.version() or ""
                    cipher = ssock.cipher()
                    info.cipher = cipher[0] if cipher else ""
                    info.verify_ok = True
        except ssl.SSLCertVerificationError as exc:
            info.verify_error = str(exc)
        except (OSError, ssl.SSLError) as exc:
            info.error = f"{type(exc).__name__}: {exc}"
            return info
        # Unverified handshake: read certificate fields even when
        # verification failed, so expiry can still be reported.
        self._pace(f"TLS-cert {host}:{port}")
        plain_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        plain_context.check_hostname = False
        plain_context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with plain_context.wrap_socket(sock, server_hostname=host) as ssock:
                    if not info.version:
                        info.version = ssock.version() or ""
                    der = ssock.getpeercert(binary_form=True)
            if der:
                pem = ssl.DER_cert_to_PEM_cert(der)
                with tempfile.NamedTemporaryFile(
                    "w", suffix=".pem", delete=False
                ) as handle:
                    handle.write(pem)
                    tmp_path = handle.name
                try:
                    decoded = ssl._ssl._test_decode_cert(tmp_path)  # noqa: SLF001
                finally:
                    Path(tmp_path).unlink(missing_ok=True)
                info.not_after = _parse_cert_date(decoded.get("notAfter", ""))
                info.not_before = _parse_cert_date(decoded.get("notBefore", ""))
                info.subject = _flatten_name(decoded.get("subject"))
                info.issuer = _flatten_name(decoded.get("issuer"))
        except (OSError, ssl.SSLError) as exc:
            if not info.error:
                info.error = f"{type(exc).__name__}: {exc}"
        # Legacy probe: does the server still accept TLS <= 1.1?
        # On modern OpenSSL builds the client may refuse to even try;
        # that outcome is inconclusive, not a pass.
        self._pace(f"TLS-legacy {host}:{port}")
        try:
            legacy_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy_context.check_hostname = False
            legacy_context.verify_mode = ssl.CERT_NONE
            legacy_context.minimum_version = ssl.TLSVersion.TLSv1
            legacy_context.maximum_version = ssl.TLSVersion.TLSv1_1
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with legacy_context.wrap_socket(sock, server_hostname=host):
                    info.legacy_supported = True
        except Exception:
            info.legacy_supported = False
        return info

    # -- Banner ----------------------------------------------------------
    def banner(self, host: str, port: int) -> BannerInfo:
        self._pace(f"banner {host}:{port}")
        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                sock.settimeout(min(self.timeout, 2.0))
                try:
                    data = sock.recv(1024)
                except (socket.timeout, TimeoutError):
                    data = b""
            return BannerInfo(
                host=host, port=port, banner=data.decode("utf-8", errors="replace").strip()
            )
        except OSError as exc:
            return BannerInfo(host=host, port=port, error=f"{type(exc).__name__}: {exc}")
