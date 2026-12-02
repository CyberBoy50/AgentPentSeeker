"""Reporter agent: JSON, SARIF 2.1.0 and human-readable reports."""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .analyst import Finding
from .rules import ALL_RULES, SECURITY_RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_URI = "https://github.com/CyberBoy50/AgentPentSeeker"


def summarize(findings: list[Finding], targets: list[str]) -> dict:
    counts = Counter(f.severity for f in findings)
    return {
        "targets": targets,
        "total_findings": len(findings),
        "severity_counts": {
            level: counts.get(level, 0)
            for level in ("critical", "high", "medium", "low", "info")
        },
        "top_findings": [f.to_dict() for f in findings[:5]],
    }


def build_report(
    *,
    run_id: int | None,
    status: str,
    plan_dict: dict,
    findings: list[Finding],
    requests_used: int,
    observations_errors: list[str] | None = None,
    narration: str = "",
    narration_source: str = "",
) -> dict:
    targets = plan_dict.get("targets", [])
    return {
        "tool": "AgentPentSeeker",
        "version": __version__,
        "run_id": run_id,
        "status": status,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "authorised_use_only": True,
        "plan": plan_dict,
        "requests_used": requests_used,
        "summary": summarize(findings, targets),
        "findings": [f.to_dict() for f in findings],
        "observation_errors": observations_errors or [],
        "narration": narration,
        "narration_source": narration_source,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2)


def to_sarif(report: dict) -> dict:
    findings = report.get("findings", [])
    fired_rule_ids = {f["rule_id"] for f in findings}
    rules = []
    for rule in SECURITY_RULES:
        if rule.rule_id not in fired_rule_ids:
            continue
        rules.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id.replace("-", ""),
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": rule.sarif_level},
                "properties": {"severity": rule.severity, "category": rule.category},
            }
        )
    results = []
    for finding in findings:
        rule = ALL_RULES[finding["rule_id"]]
        level = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }[finding["severity"]]
        results.append(
            {
                "ruleId": finding["rule_id"],
                "level": level,
                "message": {
                    "text": f"{finding['title']}: {finding['evidence']}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["target"]},
                        }
                    }
                ],
                "properties": {
                    "evidence": finding["evidence"],
                    "severity": finding["severity"],
                    "remediation": finding["remediation"],
                    "check": finding.get("check", ""),
                    "ruleDescription": rule.description,
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgentPentSeeker",
                        "version": __version__,
                        "informationUri": TOOL_URI,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {
                    "runId": report.get("run_id"),
                    "status": report.get("status"),
                    "requestsUsed": report.get("requests_used"),
                    "generatedAt": report.get("generated_at"),
                },
            }
        ],
    }


def to_sarif_json(report: dict) -> str:
    return json.dumps(to_sarif(report), indent=2)


def to_text(report: dict) -> str:
    summary = report["summary"]
    counts = summary["severity_counts"]
    lines: list[str] = []
    lines.append("AgentPentSeeker assessment report")
    lines.append("=" * 34)
    lines.append(f"Run: {report.get('run_id')}  Status: {report.get('status')}")
    lines.append(f"Targets: {', '.join(summary['targets']) or '(none)'}")
    lines.append(f"Requests used: {report.get('requests_used', 0)}")
    lines.append(
        "Findings: {total} (critical {critical}, high {high}, medium {medium}, "
        "low {low}, info {info})".format(total=summary["total_findings"], **counts)
    )
    lines.append("")
    if report.get("narration"):
        lines.append("Summary")
        lines.append("-------")
        lines.append(report["narration"])
        if report.get("narration_source"):
            lines.append(f"(narration: {report['narration_source']})")
        lines.append("")
    if report["findings"]:
        lines.append("Findings")
        lines.append("--------")
        for finding in report["findings"]:
            lines.append(
                f"[{finding['rule_id']}] {finding['severity'].upper()} "
                f"{finding['title']} - {finding['target']}"
            )
            lines.append(f"  evidence: {finding['evidence']}")
            lines.append(f"  fix: {finding['remediation']}")
    else:
        lines.append("No findings from the safe checks that ran.")
    if report.get("observation_errors"):
        lines.append("")
        lines.append("Observation notes")
        lines.append("-----------------")
        for error in report["observation_errors"]:
            lines.append(f"- {error}")
    lines.append("")
    lines.append("AUTHORISED USE ONLY: only assess systems you own or have written permission to test.")
    return "\n".join(lines)


class ReporterAgent:
    name = "reporter"

    def build(self, **kwargs) -> dict:
        return build_report(**kwargs)

    def render(self, report: dict, fmt: str) -> str:
        if fmt == "json":
            return to_json(report)
        if fmt == "sarif":
            return to_sarif_json(report)
        return to_text(report)
