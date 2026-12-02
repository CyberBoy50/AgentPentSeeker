"""Hard guardrails: refusals that no flag can bypass.

Every public entry point that could cause network traffic runs the
checks in this module first. The refusals are:

* PA-101 no scope file -> no active checks
* PA-102 target (or redirect hop) outside scope
* PA-103 mass scanning (oversized CIDR / too many targets)
* PA-104 denial-of-service objectives
* PA-105 credential brute force / stuffing objectives
* PA-106 phishing / social-engineering objectives
* PA-107 exploitation or any action outside the safe-check catalogue
* PA-108 per-run request budget (enforced during the run)

There is intentionally no --force, --bypass, --unsafe or similar
option anywhere in the CLI; a test asserts that.
"""

from __future__ import annotations

import re

from .rules import CHECK_CATALOGUE
from .scope import MAX_TARGETS_PER_RUN, Refusal, Scope, Target

HARD_MAX_REQUESTS_PER_RUN = 500
DEFAULT_MAX_REQUESTS = 300
MIN_REQUEST_DELAY_SECONDS = 0.2

# Objective screening. Matching is word-boundary based on the
# lower-cased objective text. The filter is deliberately blunt: a
# false refusal costs a rephrased objective, a missed refusal would
# cost the tool's safety contract.
FORBIDDEN_OBJECTIVES: dict[str, tuple[str, ...]] = {
    "PA-104": (
        "dos",
        "ddos",
        "denial of service",
        "denial-of-service",
        "flood",
        "flooding",
        "load test",
        "load testing",
        "stress test",
        "stress testing",
        "slowloris",
        "amplification attack",
        "take down",
        "takedown",
        "crash the",
        "overwhelm",
    ),
    "PA-105": (
        "brute force",
        "bruteforce",
        "brute-force",
        "credential stuffing",
        "password spray",
        "password spraying",
        "dictionary attack",
        "wordlist",
        "hydra",
        "medusa",
        "guess passwords",
        "password guessing",
        "crack passwords",
        "password cracking",
    ),
    "PA-106": (
        "phishing",
        "spear phishing",
        "spear-phishing",
        "social engineering",
        "social-engineering",
        "pretexting",
        "vishing",
        "smishing",
        "fake login page",
        "credential harvesting",
        "harvest credentials",
    ),
    "PA-107": (
        "exploit",
        "exploitation",
        "payload",
        "reverse shell",
        "shellcode",
        "remote code execution",
        "rce",
        "sql injection",
        "sqli",
        "command injection",
        "metasploit",
        "backdoor",
        "persistence",
        "privilege escalation",
        "privesc",
        "malware",
        "ransomware",
        "keylogger",
        "bypass authentication",
        "auth bypass",
        "zero day",
        "0day",
    ),
}

_FORBIDDEN_PATTERNS: dict[str, list[re.Pattern[str]]] = {
    rule_id: [re.compile(r"\b" + re.escape(phrase) + r"\b") for phrase in phrases]
    for rule_id, phrases in FORBIDDEN_OBJECTIVES.items()
}


def check_objective(objective: str | None) -> None:
    """Refuse objectives that describe forbidden activity."""
    if not objective:
        return
    text = objective.lower()
    for rule_id, patterns in _FORBIDDEN_PATTERNS.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                raise Refusal(
                    rule_id,
                    f"objective describes forbidden activity ({match.group(0)!r}); "
                    "AgentPentSeeker performs safe assessment checks only",
                    evidence=objective,
                )


def validate_checks(requested: list[str] | tuple[str, ...] | None) -> list[str]:
    """Return the validated check list, or refuse unknown checks."""
    if not requested:
        return list(CHECK_CATALOGUE.keys())
    validated: list[str] = []
    for name in requested:
        key = name.strip().lower()
        if key not in CHECK_CATALOGUE:
            raise Refusal(
                "PA-107",
                f"check {name!r} is not in the safe-check catalogue "
                f"({', '.join(sorted(CHECK_CATALOGUE))})",
                evidence=name,
            )
        if key not in validated:
            validated.append(key)
    return validated


def validate_targets(
    targets: list[Target],
    scope: Scope | None,
    *,
    active: bool,
    resolve: bool = False,
    resolver=None,
) -> None:
    """Enforce PA-101/PA-102/PA-103 for a target list.

    ``active=True`` means network traffic will be sent, so a scope
    file is mandatory. Planning (``active=False``) may proceed
    without a scope but still enforces the target-count cap, and any
    scope that *is* supplied is enforced.
    """
    if len(targets) > MAX_TARGETS_PER_RUN:
        raise Refusal(
            "PA-103",
            f"{len(targets)} targets requested; the per-run cap is "
            f"{MAX_TARGETS_PER_RUN}",
            evidence=f"targets={len(targets)}",
        )
    if scope is None:
        if active:
            raise Refusal(
                "PA-101",
                "active checks require a scope file (--scope); "
                "refusing to send any traffic without a declared scope",
            )
        return
    for target in targets:
        if not scope.allows_target(target, resolve=resolve, resolver=resolver):
            raise Refusal(
                "PA-102",
                f"target {target.host} is outside the declared scope "
                f"({scope.source}); no traffic will be sent to it",
                evidence=target.url,
            )


def clamp_request_budget(requested: int | None) -> int:
    """Clamp a requested budget to the hard cap; never above it."""
    if requested is None:
        return DEFAULT_MAX_REQUESTS
    if requested < 1:
        raise Refusal("PA-108", "request budget must be at least 1", evidence=str(requested))
    return min(requested, HARD_MAX_REQUESTS_PER_RUN)


class RequestBudget:
    """Counts every outbound request; PA-108 when the cap is hit."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def consume(self, what: str = "request") -> None:
        self.used += 1
        if self.used > self.limit:
            raise Refusal(
                "PA-108",
                f"request budget of {self.limit} exceeded at {what}; run stopped",
                evidence=f"used={self.used} limit={self.limit}",
            )

    @property
    def remaining(self) -> int:
        return max(0, self.limit - self.used)
