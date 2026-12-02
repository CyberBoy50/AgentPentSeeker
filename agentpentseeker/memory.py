"""Persistent memory: SQLite store for runs, targets and findings.

The memory lets later runs (and the operator) see what was assessed,
what was found, and what was refused. Refused runs are recorded too:
the audit trail includes the attempts that never sent traffic.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    scope_source TEXT NOT NULL DEFAULT '',
    targets_json TEXT NOT NULL DEFAULT '[]',
    checks_json TEXT NOT NULL DEFAULT '[]',
    estimate_json TEXT NOT NULL DEFAULT '{}',
    requests_used INTEGER NOT NULL DEFAULT 0,
    refusal_rule TEXT NOT NULL DEFAULT '',
    refusal_evidence TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id),
    rule_id TEXT NOT NULL,
    target TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,
    remediation TEXT NOT NULL,
    check_name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS targets (
    host TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    runs_count INTEGER NOT NULL DEFAULT 0
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_db_path() -> Path:
    return Path.home() / ".agentpentseeker" / "memory.db"


class Memory:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else default_db_path()
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "Memory":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- writes ----------------------------------------------------------
    def start_run(
        self,
        *,
        objective: str,
        scope_source: str,
        targets: list[str],
        checks: list[str],
        estimate: dict,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO runs (started_at, status, objective, scope_source,"
            " targets_json, checks_json, estimate_json) VALUES (?, 'running', ?, ?, ?, ?, ?)",
            (
                _now_iso(),
                objective,
                scope_source,
                json.dumps(targets),
                json.dumps(checks),
                json.dumps(estimate),
            ),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def finish_run(self, run_id: int, *, status: str, requests_used: int) -> None:
        self.conn.execute(
            "UPDATE runs SET finished_at = ?, status = ?, requests_used = ? WHERE id = ?",
            (_now_iso(), status, requests_used, run_id),
        )
        self.conn.commit()

    def record_refusal(
        self,
        *,
        objective: str,
        scope_source: str,
        targets: list[str],
        checks: list[str],
        rule_id: str,
        evidence: str,
    ) -> int:
        cursor = self.conn.execute(
            "INSERT INTO runs (started_at, finished_at, status, objective,"
            " scope_source, targets_json, checks_json, refusal_rule,"
            " refusal_evidence) VALUES (?, ?, 'refused', ?, ?, ?, ?, ?, ?)",
            (
                _now_iso(),
                _now_iso(),
                objective,
                scope_source,
                json.dumps(targets),
                json.dumps(checks),
                rule_id,
                evidence,
            ),
        )
        self.conn.commit()
        return int(cursor.lastrowid)

    def record_findings(self, run_id: int, findings: list) -> None:
        self.conn.executemany(
            "INSERT INTO findings (run_id, rule_id, target, severity, title,"
            " evidence, remediation, check_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (
                    run_id,
                    f.rule_id,
                    f.target,
                    f.severity,
                    f.title,
                    f.evidence,
                    f.remediation,
                    f.check,
                )
                for f in findings
            ],
        )
        self.conn.commit()

    def touch_targets(self, hosts: list[str]) -> None:
        now = _now_iso()
        for host in hosts:
            self.conn.execute(
                "INSERT INTO targets (host, first_seen, last_seen, runs_count)"
                " VALUES (?, ?, ?, 1)"
                " ON CONFLICT(host) DO UPDATE SET last_seen = excluded.last_seen,"
                " runs_count = runs_count + 1",
                (host, now, now),
            )
        self.conn.commit()

    # -- reads -----------------------------------------------------------
    def history(self, limit: int = 20) -> list[dict]:
        rows = self.conn.execute(
            "SELECT r.*, (SELECT COUNT(*) FROM findings f WHERE f.run_id = r.id)"
            " AS findings_count FROM runs r ORDER BY r.id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_run(self, run_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return dict(row) if row else None

    def findings_for_run(self, run_id: int) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE run_id = ? ORDER BY id", (run_id,)
        ).fetchall()
        return [dict(row) for row in rows]

    def findings_for_target(self, host_fragment: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE target LIKE ? ORDER BY id DESC",
            (f"%{host_fragment}%",),
        ).fetchall()
        return [dict(row) for row in rows]

    def stats(self) -> dict:
        runs = self.conn.execute("SELECT COUNT(*) AS c FROM runs").fetchone()["c"]
        refused = self.conn.execute(
            "SELECT COUNT(*) AS c FROM runs WHERE status = 'refused'"
        ).fetchone()["c"]
        findings = self.conn.execute("SELECT COUNT(*) AS c FROM findings").fetchone()["c"]
        targets = self.conn.execute("SELECT COUNT(*) AS c FROM targets").fetchone()["c"]
        return {
            "runs": runs,
            "refused_runs": refused,
            "findings": findings,
            "known_targets": targets,
        }
