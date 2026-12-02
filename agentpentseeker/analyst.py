"""Analyst agent: maps recon observations to numbered findings.

Every finding carries evidence: the exact header state, status code,
certificate date, banner text, or body marker that triggered the
rule. Findings are deduplicated per (rule, target, evidence key).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

from .recon import TargetObservation
from .rules import ALL_RULES, ROBOTS_SENSITIVE_KEYWORDS, SENSITIVE_PATHS

VERSION_PATTERN = re.compile(
    r"(apache|nginx|microsoft-iis|lighttpd|tomcat|jetty|php|openssl|openssh|"
    r"vsftpd|proftpd|exim|postfix|mysql|node\.?js|express|python|ruby|"
    r"wordpress|drupal|joomla)[\s/]*v?\d+\.\d+",
    re.IGNORECASE,
)
LEGACY_TLS_VERSIONS = {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}
DIRECTORY_LISTING_MARKERS = ("index of /", "<title>index of", "directory listing for")


@dataclass
class Finding:
    rule_id: str
    target: str
    severity: str
    title: str
    evidence: str
    remediation: str
    check: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "target": self.target,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "check": self.check,
        }


def _finding(rule_id: str, target: str, evidence: str, check: str, severity: str | None = None) -> Finding:
    rule = ALL_RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        target=target,
        severity=severity or rule.severity,
        title=rule.title,
        evidence=evidence,
        remediation=rule.remediation,
        check=check,
    )


def _cookie_name(cookie: str) -> str:
    return cookie.split("=", 1)[0].strip() or "(unnamed)"


def _cookie_has(cookie: str, attribute: str) -> bool:
    parts = [p.strip().lower() for p in cookie.split(";")[1:]]
    return any(p == attribute or p.startswith(attribute + "=") for p in parts)


class AnalystAgent:
    name = "analyst"

    def analyze(
        self,
        observations: list[TargetObservation],
        checks: list[str],
        *,
        now: datetime | None = None,
    ) -> list[Finding]:
        moment = now or datetime.now(timezone.utc)
        findings: list[Finding] = []
        for obs in observations:
            findings.extend(self._analyze_one(obs, checks, moment))
        deduped: list[Finding] = []
        seen: set[tuple[str, str, str]] = set()
        for finding in findings:
            key = (finding.rule_id, finding.target, finding.evidence)
            if key not in seen:
                seen.add(key)
                deduped.append(finding)
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        deduped.sort(key=lambda f: (order[f.severity], f.rule_id, f.target))
        return deduped

    def _analyze_one(
        self, obs: TargetObservation, checks: list[str], now: datetime
    ) -> list[Finding]:
        findings: list[Finding] = []
        target_url = obs.target.url
        base = obs.base
        base_ok = base is not None and base.status != 0
        final_scheme = ""
        if base_ok:
            final_scheme = base.final_url.split("://", 1)[0] if "://" in base.final_url else obs.target.scheme

        if base_ok and "headers" in checks:
            findings.extend(self._header_findings(obs, final_scheme))
        if base_ok and "cookies" in checks:
            findings.extend(self._cookie_findings(obs, final_scheme))
        if "banner" in checks or "headers" in checks:
            findings.extend(self._disclosure_findings(obs))
        if "tls" in checks and obs.tls is not None:
            findings.extend(self._tls_findings(obs, now))
        if "paths" in checks:
            findings.extend(self._path_findings(obs))
        if "redirect" in checks:
            findings.extend(self._redirect_findings(obs))
        if "robots" in checks and obs.robots is not None:
            findings.extend(self._robots_findings(obs))
        if "securitytxt" in checks and obs.security_txt is not None:
            if obs.security_txt.status != 200:
                findings.append(
                    _finding(
                        "PA-016",
                        target_url,
                        f"GET /.well-known/security.txt returned HTTP {obs.security_txt.status}",
                        "securitytxt",
                    )
                )
        return findings

    # -- headers ---------------------------------------------------------
    def _header_findings(self, obs: TargetObservation, final_scheme: str) -> list[Finding]:
        base = obs.base
        assert base is not None
        target_url = obs.target.url
        findings: list[Finding] = []
        if final_scheme == "https" and not base.header("strict-transport-security"):
            findings.append(
                _finding("PA-001", target_url, "Strict-Transport-Security header absent on HTTPS response", "headers")
            )
        csp = base.header("content-security-policy")
        if not csp:
            findings.append(
                _finding("PA-002", target_url, "Content-Security-Policy header absent", "headers")
            )
        xcto = (base.header("x-content-type-options") or "").strip().lower()
        if xcto != "nosniff":
            evidence = (
                f"X-Content-Type-Options: {base.header('x-content-type-options')}"
                if base.header("x-content-type-options")
                else "X-Content-Type-Options header absent"
            )
            findings.append(_finding("PA-003", target_url, evidence, "headers"))
        xfo = base.header("x-frame-options")
        frame_ancestors = bool(csp and "frame-ancestors" in csp.lower())
        if not xfo and not frame_ancestors:
            findings.append(
                _finding(
                    "PA-004",
                    target_url,
                    "X-Frame-Options absent and CSP has no frame-ancestors directive",
                    "headers",
                )
            )
        if not base.header("referrer-policy"):
            findings.append(
                _finding("PA-005", target_url, "Referrer-Policy header absent", "headers")
            )
        return findings

    # -- cookies ---------------------------------------------------------
    def _cookie_findings(self, obs: TargetObservation, final_scheme: str) -> list[Finding]:
        base = obs.base
        assert base is not None
        findings: list[Finding] = []
        for cookie in base.set_cookies:
            name = _cookie_name(cookie)
            if final_scheme == "https" and not _cookie_has(cookie, "secure"):
                findings.append(
                    _finding("PA-006", obs.target.url, f"cookie '{name}' set without Secure: {cookie[:120]}", "cookies")
                )
            if not _cookie_has(cookie, "httponly"):
                findings.append(
                    _finding("PA-007", obs.target.url, f"cookie '{name}' set without HttpOnly: {cookie[:120]}", "cookies")
                )
            if not _cookie_has(cookie, "samesite"):
                findings.append(
                    _finding("PA-008", obs.target.url, f"cookie '{name}' set without SameSite: {cookie[:120]}", "cookies")
                )
        return findings

    # -- disclosure ------------------------------------------------------
    def _disclosure_findings(self, obs: TargetObservation) -> list[Finding]:
        findings: list[Finding] = []
        base = obs.base
        if base is not None and base.status != 0:
            for header_name in ("server", "x-powered-by"):
                value = base.header(header_name)
                if value and VERSION_PATTERN.search(value):
                    findings.append(
                        _finding(
                            "PA-009",
                            obs.target.url,
                            f"{header_name} header discloses version: {value[:120]}",
                            "headers",
                        )
                    )
                elif header_name == "x-powered-by" and value:
                    findings.append(
                        _finding(
                            "PA-009",
                            obs.target.url,
                            f"x-powered-by header present: {value[:120]}",
                            "headers",
                            severity="info",
                        )
                    )
        if obs.banner is not None and obs.banner.banner:
            banner_text = obs.banner.banner
            if VERSION_PATTERN.search(banner_text):
                findings.append(
                    _finding(
                        "PA-009",
                        obs.target.url,
                        f"service banner on port {obs.banner.port} discloses version: {banner_text[:120]}",
                        "banner",
                    )
                )
        return findings

    # -- TLS -------------------------------------------------------------
    def _tls_findings(self, obs: TargetObservation, now: datetime) -> list[Finding]:
        tls = obs.tls
        assert tls is not None
        findings: list[Finding] = []
        if tls.error and not tls.not_after and not tls.verify_error:
            return findings  # could not assess; error already recorded on the observation
        if tls.not_after is not None:
            days_left = (tls.not_after - now).days
            if days_left < 0:
                findings.append(
                    _finding(
                        "PA-010",
                        obs.target.url,
                        f"certificate expired on {tls.not_after.date().isoformat()} ({-days_left} days ago); subject: {tls.subject or 'unknown'}",
                        "tls",
                        severity="critical",
                    )
                )
            elif days_left <= 30:
                findings.append(
                    _finding(
                        "PA-010",
                        obs.target.url,
                        f"certificate expires on {tls.not_after.date().isoformat()} ({days_left} days left); subject: {tls.subject or 'unknown'}",
                        "tls",
                        severity="high" if days_left <= 7 else "medium",
                    )
                )
        if not tls.verify_ok and tls.verify_error:
            findings.append(
                _finding(
                    "PA-010",
                    obs.target.url,
                    f"certificate verification failed: {tls.verify_error[:200]}",
                    "tls",
                )
            )
        if tls.version in LEGACY_TLS_VERSIONS:
            findings.append(
                _finding(
                    "PA-011",
                    obs.target.url,
                    f"negotiated TLS version is {tls.version} (cipher: {tls.cipher or 'unknown'})",
                    "tls",
                )
            )
        elif tls.legacy_supported:
            findings.append(
                _finding(
                    "PA-011",
                    obs.target.url,
                    "server accepted a TLS 1.1 (or older) handshake in the legacy probe",
                    "tls",
                    severity="medium",
                )
            )
        return findings

    # -- paths -----------------------------------------------------------
    def _path_findings(self, obs: TargetObservation) -> list[Finding]:
        findings: list[Finding] = []
        severities = dict(SENSITIVE_PATHS)
        for path, response in obs.path_results.items():
            if response.status == 200:
                findings.append(
                    _finding(
                        "PA-012",
                        obs.target.url,
                        f"GET {path} returned HTTP 200 ({len(response.body)} body bytes sampled)",
                        "paths",
                        severity=severities.get(path, "medium"),
                    )
                )
            body_lower = response.body.lower()
            if any(marker in body_lower for marker in DIRECTORY_LISTING_MARKERS):
                findings.append(
                    _finding(
                        "PA-013",
                        obs.target.url,
                        f"GET {path} body contains a directory-listing marker",
                        "paths",
                    )
                )
        if obs.base is not None and obs.base.status == 200:
            body_lower = obs.base.body.lower()
            if any(marker in body_lower for marker in DIRECTORY_LISTING_MARKERS):
                findings.append(
                    _finding(
                        "PA-013",
                        obs.target.url,
                        "base response body contains a directory-listing marker",
                        "paths",
                    )
                )
        return findings

    # -- redirect --------------------------------------------------------
    def _redirect_findings(self, obs: TargetObservation) -> list[Finding]:
        findings: list[Finding] = []
        if obs.target.scheme == "http":
            base = obs.base
            if base is not None and base.status != 0:
                final = base.final_url or obs.target.url
                if final.startswith("http://"):
                    findings.append(
                        _finding(
                            "PA-014",
                            obs.target.url,
                            f"HTTP target served HTTP {base.status} at {final} without redirecting to HTTPS",
                            "redirect",
                        )
                    )
            return findings
        variant = obs.http_variant
        if variant is not None and variant.status != 0:
            final = variant.final_url or ""
            if final.startswith("http://") and variant.status == 200:
                findings.append(
                    _finding(
                        "PA-014",
                        obs.target.url,
                        f"HTTP variant served HTTP 200 at {final} instead of redirecting to HTTPS",
                        "redirect",
                    )
                )
        return findings

    # -- robots ----------------------------------------------------------
    def _robots_findings(self, obs: TargetObservation) -> list[Finding]:
        robots = obs.robots
        assert robots is not None
        findings: list[Finding] = []
        if robots.status != 200:
            return findings
        for line in robots.body.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("disallow:"):
                path = stripped.split(":", 1)[1].strip()
                lowered = path.lower()
                if any(keyword in lowered for keyword in ROBOTS_SENSITIVE_KEYWORDS):
                    findings.append(
                        _finding(
                            "PA-015",
                            obs.target.url,
                            f"robots.txt discloses sensitive path: Disallow: {path}",
                            "robots",
                        )
                    )
        return findings
