"""Planner agent: turns targets + checks into a structured plan.

The planner performs no network traffic. It validates guardrails,
lays out the work for the recon / analyst / reporter agents, and
produces the pre-run cost estimate (requests, wall-clock seconds,
and optional LLM token cost) that is shown before anything runs.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .guardrails import MIN_REQUEST_DELAY_SECONDS
from .rules import SENSITIVE_PATHS
from .scope import Scope, Target

AVG_REQUEST_SECONDS = 0.35
NARRATION_INPUT_TOKENS = 900
NARRATION_OUTPUT_TOKENS = 450


@dataclass
class CostEstimate:
    targets: int
    checks: list[str]
    requests: int
    requests_per_target: int
    est_seconds: float
    llm_tokens: int
    llm_cost_usd: float
    llm_note: str

    def to_dict(self) -> dict:
        return {
            "targets": self.targets,
            "checks": self.checks,
            "estimated_requests": self.requests,
            "requests_per_target": self.requests_per_target,
            "estimated_seconds": round(self.est_seconds, 1),
            "estimated_llm_tokens": self.llm_tokens,
            "estimated_llm_cost_usd": round(self.llm_cost_usd, 4),
            "llm_note": self.llm_note,
            "note": "request estimate counts base requests; redirect hops may add a few more, all bounded by the hard request budget (PA-108)",
        }


def requests_per_target(checks: list[str], target: Target) -> int:
    count = 1  # base fetch (headers + cookies read from it)
    if "redirect" in checks and target.scheme == "https":
        count += 1  # HTTP variant fetch
    if "paths" in checks:
        count += len(SENSITIVE_PATHS)
    if "robots" in checks:
        count += 1
    if "securitytxt" in checks:
        count += 1
    if "tls" in checks and target.scheme == "https":
        count += 3  # verified + cert-read + legacy handshakes
    if "banner" in checks:
        count += 1
    return count


def estimate_cost(
    targets: list[Target],
    checks: list[str],
    *,
    narrate: bool = False,
    llm_price_per_1k_tokens: float = 0.0,
    min_delay: float = MIN_REQUEST_DELAY_SECONDS,
) -> CostEstimate:
    per_target = [requests_per_target(checks, t) for t in targets]
    total_requests = sum(per_target)
    est_seconds = total_requests * (min_delay + AVG_REQUEST_SECONDS)
    if narrate:
        tokens = NARRATION_INPUT_TOKENS + NARRATION_OUTPUT_TOKENS
        if llm_price_per_1k_tokens > 0:
            cost = tokens / 1000.0 * llm_price_per_1k_tokens
            note = f"cloud-priced at ${llm_price_per_1k_tokens}/1k tokens"
        else:
            cost = 0.0
            note = "local Ollama narration: $0 (runs on your machine)"
    else:
        tokens = 0
        cost = 0.0
        note = "narration disabled: no LLM cost"
    return CostEstimate(
        targets=len(targets),
        checks=list(checks),
        requests=total_requests,
        requests_per_target=per_target[0] if per_target else 0,
        est_seconds=est_seconds,
        llm_tokens=tokens,
        llm_cost_usd=cost,
        llm_note=note,
    )


@dataclass
class Plan:
    targets: list[Target]
    checks: list[str]
    objective: str
    scope_summary: dict | None
    active_checks_allowed: bool
    steps: list[dict] = field(default_factory=list)
    estimate: CostEstimate | None = None

    def to_dict(self) -> dict:
        return {
            "objective": self.objective,
            "active_checks_allowed": self.active_checks_allowed,
            "scope": self.scope_summary,
            "targets": [t.url for t in self.targets],
            "checks": self.checks,
            "steps": self.steps,
            "estimate": self.estimate.to_dict() if self.estimate else None,
        }


class PlannerAgent:
    name = "planner"

    def plan(
        self,
        targets: list[Target],
        checks: list[str],
        *,
        objective: str = "",
        scope: Scope | None = None,
        narrate: bool = False,
        llm_price_per_1k_tokens: float = 0.0,
        min_delay: float = MIN_REQUEST_DELAY_SECONDS,
    ) -> Plan:
        steps: list[dict] = [
            {
                "agent": "planner",
                "action": "validate guardrails (PA-101..PA-107) and build this plan",
            }
        ]
        for target in targets:
            steps.append(
                {
                    "agent": "recon",
                    "action": f"safe checks [{', '.join(checks)}]",
                    "target": target.url,
                }
            )
        steps.append(
            {"agent": "analyst", "action": "map observations to PA-001..PA-016 findings with evidence"}
        )
        steps.append(
            {"agent": "reporter", "action": "write report (text/JSON/SARIF) and persist run to memory"}
        )
        if narrate:
            steps.append(
                {"agent": "reporter", "action": "narrate summary via local Ollama (template fallback)"}
            )
        estimate = estimate_cost(
            targets,
            checks,
            narrate=narrate,
            llm_price_per_1k_tokens=llm_price_per_1k_tokens,
            min_delay=min_delay,
        )
        return Plan(
            targets=targets,
            checks=checks,
            objective=objective,
            scope_summary=scope.summary() if scope else None,
            active_checks_allowed=scope is not None,
            steps=steps,
            estimate=estimate,
        )
