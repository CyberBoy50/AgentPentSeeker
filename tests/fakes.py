"""Shared test fakes: an in-memory transport with the real interface.

No test in this suite contacts a real external target. Network-level
tests use either this fake or a localhost http.server fixture.
"""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agentpentseeker.guardrails import RequestBudget
from agentpentseeker.transport import BannerInfo, HttpResponse, TlsInfo


def make_response(
    url: str,
    status: int = 200,
    headers: dict | None = None,
    body: str = "",
    set_cookies: list[str] | None = None,
    final_url: str | None = None,
) -> HttpResponse:
    return HttpResponse(
        url=url,
        status=status,
        headers={k.lower(): v for k, v in (headers or {}).items()},
        set_cookies=set_cookies or [],
        body=body,
        final_url=final_url or url,
    )


def good_tls(host: str = "example.test", days: int = 90) -> TlsInfo:
    now = datetime.now(timezone.utc)
    return TlsInfo(
        host=host,
        port=443,
        version="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        not_before=now - timedelta(days=10),
        not_after=now + timedelta(days=days),
        subject="CN=example.test",
        issuer="CN=Test CA",
        verify_ok=True,
    )


class FakeTransport:
    """Canned responses keyed by URL; consumes budget like the real one."""

    def __init__(self, budget: RequestBudget | None = None) -> None:
        self.budget = budget or RequestBudget(500)
        self.responses: dict[str, HttpResponse] = {}
        self.tls: dict[str, TlsInfo] = {}
        self.banners: dict[str, BannerInfo] = {}
        self.calls: list[str] = []

    def fetch(self, url: str, follow_redirects: bool = True) -> HttpResponse:
        self.budget.consume(f"GET {url}")
        self.calls.append(url)
        if url in self.responses:
            return self.responses[url]
        return make_response(url, status=404, body="not found")

    def tls_info(self, host: str, port: int = 443) -> TlsInfo:
        self.budget.consume(f"TLS {host}:{port}")
        self.calls.append(f"tls://{host}:{port}")
        return self.tls.get(host, good_tls(host))

    def banner(self, host: str, port: int) -> BannerInfo:
        self.budget.consume(f"banner {host}:{port}")
        self.calls.append(f"banner://{host}:{port}")
        return self.banners.get(host, BannerInfo(host=host, port=port, banner=""))
