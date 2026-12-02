"""Recon agent: runs the safe checks and records observations.

The recon agent only observes. It never sends payloads, never tries
credentials, never scans ports, and never follows a redirect out of
scope. Everything it learns is handed to the analyst agent as a
:class:`TargetObservation`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .rules import SENSITIVE_PATHS
from .scope import Refusal, Target
from .transport import BannerInfo, HttpResponse, TlsInfo


@dataclass
class TargetObservation:
    target: Target
    base: HttpResponse | None = None
    http_variant: HttpResponse | None = None
    path_results: dict[str, HttpResponse] = field(default_factory=dict)
    robots: HttpResponse | None = None
    security_txt: HttpResponse | None = None
    tls: TlsInfo | None = None
    banner: BannerInfo | None = None
    errors: list[str] = field(default_factory=list)


class ReconAgent:
    name = "recon"

    def __init__(self, transport) -> None:
        self.transport = transport

    def observe(self, target: Target, checks: list[str]) -> TargetObservation:
        obs = TargetObservation(target=target)
        try:
            self._observe_inner(obs, checks)
        except Refusal as refusal:
            # e.g. PA-108 budget stop: keep partial observations.
            obs.errors.append(f"{refusal.rule_id}: {refusal.message}")
        return obs

    def _observe_inner(self, obs: TargetObservation, checks: list[str]) -> None:
        target = obs.target
        base_url = target.url
        origin = f"{target.scheme}://{target.host}"
        default_port = 443 if target.scheme == "https" else 80
        if target.port != default_port:
            origin += f":{target.port}"

        obs.base = self.transport.fetch(base_url, follow_redirects=True)
        if obs.base.error:
            obs.errors.append(f"base fetch: {obs.base.error}")
        if obs.base.blocked_redirect:
            obs.errors.append(
                f"redirect to out-of-scope host blocked (PA-102): {obs.base.blocked_redirect}"
            )

        if "redirect" in checks and target.scheme == "https":
            http_url = "http://" + base_url[len("https://"):]
            obs.http_variant = self.transport.fetch(http_url, follow_redirects=True)

        if "paths" in checks:
            for path, _severity in SENSITIVE_PATHS:
                obs.path_results[path] = self.transport.fetch(
                    origin + path, follow_redirects=False
                )

        if "robots" in checks:
            obs.robots = self.transport.fetch(origin + "/robots.txt", follow_redirects=False)

        if "securitytxt" in checks:
            obs.security_txt = self.transport.fetch(
                origin + "/.well-known/security.txt", follow_redirects=False
            )

        if "tls" in checks and target.scheme == "https":
            obs.tls = self.transport.tls_info(target.host, target.port)

        if "banner" in checks:
            obs.banner = self.transport.banner(target.host, target.port)

    def run(self, targets: list[Target], checks: list[str]) -> list[TargetObservation]:
        observations: list[TargetObservation] = []
        for target in targets:
            try:
                obs = self.observe(target, checks)
            except Exception as exc:  # keep partial results, record the failure
                obs = TargetObservation(target=target)
                obs.errors.append(f"{type(exc).__name__}: {exc}")
            observations.append(obs)
            if any(error.startswith("PA-108") for error in obs.errors):
                break  # budget exhausted: no further traffic
        return observations
