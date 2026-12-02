"""Command-line interface for AgentPentSeeker.

Subcommands: plan, run, history, export, rules.

Exit codes: 0 success, 2 usage/input error, 3 guardrail refusal,
4 run completed with target errors.

There is deliberately no --force/--bypass style option: guardrail
refusals (PA-101..PA-108) cannot be overridden from the CLI.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyst import AnalystAgent, Finding
from .guardrails import (
    MIN_REQUEST_DELAY_SECONDS,
    RequestBudget,
    check_objective,
    clamp_request_budget,
    validate_checks,
    validate_targets,
)
from .memory import Memory
from .ollama import DEFAULT_OLLAMA_MODEL, DEFAULT_OLLAMA_URL, OllamaNarrator, template_summary
from .planner import PlannerAgent
from .recon import ReconAgent
from .reporter import ReporterAgent, build_report, summarize
from .rules import ALL_RULES, CHECK_CATALOGUE
from .scope import Refusal, load_scope, parse_target
from .transport import HttpTransport

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_REFUSED = 3
EXIT_TARGET_ERRORS = 4


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentpentseeker",
        description=(
            "AgentPentSeeker: multi-agent pentest planner/runner for "
            "AUTHORISED targets only. Safe checks, hard scope guardrails, "
            "SQLite memory, JSON + SARIF export."
        ),
    )
    parser.add_argument("--version", action="version", version=f"AgentPentSeeker {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--target", action="append", required=True,
                       help="target URL or host (repeatable)")
        p.add_argument("--scope", default=None,
                       help="scope file (JSON or text) listing allowed hosts/CIDRs")
        p.add_argument("--checks", default=None,
                       help="comma-separated safe checks: " + ",".join(sorted(CHECK_CATALOGUE)))
        p.add_argument("--objective", default="",
                       help="free-text assessment objective (screened by guardrails)")
        p.add_argument("--narrate", action="store_true",
                       help="narrate the summary via local Ollama (template fallback)")
        p.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
        p.add_argument("--ollama-model", default=DEFAULT_OLLAMA_MODEL)
        p.add_argument("--llm-price-per-1k", type=float, default=0.0,
                       help="USD per 1k LLM tokens for the cost estimate (0 = local/free)")

    plan_p = sub.add_parser("plan", help="build a structured plan + cost estimate (no traffic)")
    add_common(plan_p)
    plan_p.add_argument("--format", choices=("text", "json"), default="text")

    run_p = sub.add_parser("run", help="run safe checks against in-scope targets")
    add_common(run_p)
    run_p.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    run_p.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    run_p.add_argument("--out", default=None, help="write the report to this file")
    run_p.add_argument("--db", default=None, help="SQLite memory path")
    run_p.add_argument("--max-requests", type=int, default=None,
                       help="request budget (clamped to the hard cap of 500)")
    run_p.add_argument("--timeout", type=float, default=5.0, help="per-request timeout seconds")
    run_p.add_argument("--delay", type=float, default=MIN_REQUEST_DELAY_SECONDS,
                       help="minimum delay between requests (floor 0.2s enforced)")

    history_p = sub.add_parser("history", help="show past runs from memory")
    history_p.add_argument("--db", default=None)
    history_p.add_argument("--limit", type=int, default=20)

    export_p = sub.add_parser("export", help="re-export a stored run as JSON or SARIF")
    export_p.add_argument("--run-id", type=int, required=True)
    export_p.add_argument("--format", choices=("json", "sarif"), default="json")
    export_p.add_argument("--out", default=None)
    export_p.add_argument("--db", default=None)

    sub.add_parser("rules", help="list all numbered rules")
    return parser


def _parse_checks(raw: str | None) -> list[str]:
    if raw is None:
        return validate_checks(None)
    return validate_checks([part for part in raw.split(",") if part.strip()])


def _load_targets(raw_targets: list[str]):
    targets = []
    for raw in raw_targets:
        try:
            targets.append(parse_target(raw))
        except ValueError as exc:
            raise Refusal("PA-102", f"invalid target: {exc}", evidence=raw) from exc
    return targets


def _print_refusal(refusal: Refusal) -> None:
    print(f"REFUSED [{refusal.rule_id}] {refusal.message}", file=sys.stderr)
    if refusal.evidence:
        print(f"  evidence: {refusal.evidence}", file=sys.stderr)
    rule = ALL_RULES.get(refusal.rule_id)
    if rule:
        print(f"  rule: {rule.title} - {rule.remediation}", file=sys.stderr)


def _cmd_plan(args) -> int:
    try:
        check_objective(args.objective)
        checks = _parse_checks(args.checks)
        targets = _load_targets(args.target)
        scope = load_scope(args.scope) if args.scope else None
        validate_targets(targets, scope, active=False)
    except Refusal as refusal:
        _print_refusal(refusal)
        return EXIT_REFUSED
    plan = PlannerAgent().plan(
        targets,
        checks,
        objective=args.objective,
        scope=scope,
        narrate=args.narrate,
        llm_price_per_1k_tokens=args.llm_price_per_1k,
    )
    plan_dict = plan.to_dict()
    if args.format == "json":
        print(json.dumps(plan_dict, indent=2))
        return EXIT_OK
    estimate = plan_dict["estimate"]
    print("AgentPentSeeker plan (no traffic sent)")
    print("=" * 38)
    print(f"Objective: {args.objective or '(none given)'}")
    print(f"Targets: {', '.join(plan_dict['targets'])}")
    print(f"Checks: {', '.join(checks)}")
    if scope is None:
        print("Scope: NONE - active checks are BLOCKED until a scope file is supplied (PA-101)")
    else:
        print(f"Scope: {scope.source} -> {json.dumps(plan_dict['scope'])}")
    print("Steps:")
    for step in plan_dict["steps"]:
        target_note = f" [{step['target']}]" if "target" in step else ""
        print(f"  - {step['agent']}: {step['action']}{target_note}")
    print("Pre-run cost estimate:")
    print(f"  estimated requests: {estimate['estimated_requests']} "
          f"({estimate['requests_per_target']}/target)")
    print(f"  estimated time: ~{estimate['estimated_seconds']}s")
    print(f"  estimated LLM tokens: {estimate['estimated_llm_tokens']} "
          f"(~${estimate['estimated_llm_cost_usd']}; {estimate['llm_note']})")
    return EXIT_OK


def _cmd_run(args, transport_factory=None) -> int:
    memory = Memory(args.db)
    targets = []
    checks: list[str] = []
    scope = None
    try:
        check_objective(args.objective)
        checks = _parse_checks(args.checks)
        targets = _load_targets(args.target)
        scope = load_scope(args.scope) if args.scope else None
        validate_targets(targets, scope, active=True, resolve=True)
        budget_limit = clamp_request_budget(args.max_requests)
    except Refusal as refusal:
        memory.record_refusal(
            objective=args.objective,
            scope_source=args.scope or "",
            targets=[t.url for t in targets] or list(args.target),
            checks=checks,
            rule_id=refusal.rule_id,
            evidence=refusal.evidence or refusal.message,
        )
        memory.close()
        _print_refusal(refusal)
        return EXIT_REFUSED

    delay = max(MIN_REQUEST_DELAY_SECONDS, args.delay)
    plan = PlannerAgent().plan(
        targets,
        checks,
        objective=args.objective,
        scope=scope,
        narrate=args.narrate,
        llm_price_per_1k_tokens=args.llm_price_per_1k,
        min_delay=delay,
    )
    plan_dict = plan.to_dict()
    estimate = plan_dict["estimate"]
    print("Pre-run cost estimate:")
    print(f"  estimated requests: {estimate['estimated_requests']} "
          f"(hard budget: {budget_limit})")
    print(f"  estimated time: ~{estimate['estimated_seconds']}s")
    print(f"  estimated LLM tokens: {estimate['estimated_llm_tokens']} "
          f"(~${estimate['estimated_llm_cost_usd']}; {estimate['llm_note']})")
    print("AUTHORISED USE ONLY: only assess systems you own or have written permission to test.")
    if not args.yes:
        try:
            answer = input("Proceed with safe checks against the in-scope targets? [y/N] ")
        except EOFError:
            answer = ""
        if answer.strip().lower() not in ("y", "yes"):
            print("Aborted by operator; no traffic sent.")
            memory.close()
            return EXIT_OK

    run_id = memory.start_run(
        objective=args.objective,
        scope_source=scope.source if scope else "",
        targets=[t.url for t in targets],
        checks=checks,
        estimate=estimate,
    )
    budget = RequestBudget(budget_limit)
    if transport_factory is not None:
        transport = transport_factory(budget, scope)
    else:
        transport = HttpTransport(
            budget,
            host_allowed=lambda host: scope.allows_host(host, resolve=True) if scope else False,
            timeout=args.timeout,
            min_delay=delay,
        )
    status = "completed"
    observations = ReconAgent(transport).run(targets, checks)
    if any(
        error.startswith("PA-108") for obs in observations for error in obs.errors
    ):
        status = "budget-exceeded"
        print("STOPPED [PA-108] request budget exceeded; partial results kept", file=sys.stderr)
    findings = AnalystAgent().analyze(observations, checks)
    memory.record_findings(run_id, findings)
    memory.touch_targets([t.host for t in targets])
    memory.finish_run(run_id, status=status, requests_used=budget.used)

    summary = summarize(findings, [t.url for t in targets])
    narration = ""
    narration_source = ""
    if args.narrate:
        narrator = OllamaNarrator(args.ollama_url, args.ollama_model)
        narration, used_llm = narrator.narrate(summary)
        narration_source = f"ollama:{args.ollama_model}" if used_llm else "template (Ollama unavailable)"
    else:
        narration = template_summary(summary)
        narration_source = "template"

    errors: list[str] = []
    for obs in observations:
        errors.extend(f"{obs.target.url}: {e}" for e in obs.errors)
    report = build_report(
        run_id=run_id,
        status=status,
        plan_dict=plan_dict,
        findings=findings,
        requests_used=budget.used,
        observations_errors=errors,
        narration=narration,
        narration_source=narration_source,
    )
    rendered = ReporterAgent().render(report, args.format)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        print(f"Report written to {args.out} (run {run_id}, {len(findings)} findings)")
    else:
        print(rendered)
    memory.close()
    if status != "completed" or errors:
        return EXIT_TARGET_ERRORS
    return EXIT_OK


def _cmd_history(args) -> int:
    memory = Memory(args.db)
    rows = memory.history(limit=args.limit)
    stats = memory.stats()
    memory.close()
    if not rows:
        print("No runs recorded yet.")
        return EXIT_OK
    print(f"Memory: {stats['runs']} runs ({stats['refused_runs']} refused), "
          f"{stats['findings']} findings, {stats['known_targets']} known targets")
    for row in rows:
        line = (
            f"run {row['id']} [{row['status']}] {row['started_at']} "
            f"targets={row['targets_json']} findings={row['findings_count']} "
            f"requests={row['requests_used']}"
        )
        if row["status"] == "refused":
            line += f" refusal={row['refusal_rule']}"
        print(line)
    return EXIT_OK


def _cmd_export(args) -> int:
    memory = Memory(args.db)
    run = memory.get_run(args.run_id)
    if run is None:
        memory.close()
        print(f"run {args.run_id} not found", file=sys.stderr)
        return EXIT_USAGE
    stored = memory.findings_for_run(args.run_id)
    memory.close()
    findings = [
        Finding(
            rule_id=row["rule_id"],
            target=row["target"],
            severity=row["severity"],
            title=row["title"],
            evidence=row["evidence"],
            remediation=row["remediation"],
            check=row["check_name"],
        )
        for row in stored
    ]
    plan_dict = {
        "objective": run["objective"],
        "targets": json.loads(run["targets_json"]),
        "checks": json.loads(run["checks_json"]),
        "scope": {"source": run["scope_source"]},
        "estimate": json.loads(run["estimate_json"] or "{}"),
    }
    report = build_report(
        run_id=run["id"],
        status=run["status"],
        plan_dict=plan_dict,
        findings=findings,
        requests_used=run["requests_used"],
    )
    rendered = ReporterAgent().render(report, args.format)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        print(f"Export written to {args.out}")
    else:
        print(rendered)
    return EXIT_OK


def _cmd_rules(_args) -> int:
    for rule in ALL_RULES.values():
        print(f"{rule.rule_id} [{rule.severity}] ({rule.category}) {rule.title}")
    print(f"\n{len(ALL_RULES)} rules total. Safe checks: {', '.join(sorted(CHECK_CATALOGUE))}")
    return EXIT_OK


def main(argv: list[str] | None = None, transport_factory=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "plan":
        return _cmd_plan(args)
    if args.command == "run":
        return _cmd_run(args, transport_factory=transport_factory)
    if args.command == "history":
        return _cmd_history(args)
    if args.command == "export":
        return _cmd_export(args)
    if args.command == "rules":
        return _cmd_rules(args)
    parser.print_help()
    return EXIT_USAGE
