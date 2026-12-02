import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.analyst import Finding
from agentpentseeker.memory import Memory


def sample_finding() -> Finding:
    return Finding(
        rule_id="PA-002",
        target="https://example.test/",
        severity="medium",
        title="Missing Content-Security-Policy header",
        evidence="Content-Security-Policy header absent",
        remediation="Serve a restrictive CSP.",
        check="headers",
    )


class MemoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "memory.db"
        self.memory = Memory(self.db_path)
        self.addCleanup(self.memory.close)

    def test_run_lifecycle_and_findings(self):
        run_id = self.memory.start_run(
            objective="headers review",
            scope_source="scope.json",
            targets=["https://example.test/"],
            checks=["headers"],
            estimate={"estimated_requests": 1},
        )
        self.memory.record_findings(run_id, [sample_finding()])
        self.memory.touch_targets(["example.test"])
        self.memory.finish_run(run_id, status="completed", requests_used=1)
        run = self.memory.get_run(run_id)
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["requests_used"], 1)
        findings = self.memory.findings_for_run(run_id)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "PA-002")
        self.assertEqual(findings[0]["evidence"], "Content-Security-Policy header absent")

    def test_refusal_recorded(self):
        run_id = self.memory.record_refusal(
            objective="ddos it",
            scope_source="",
            targets=["https://example.test/"],
            checks=[],
            rule_id="PA-104",
            evidence="ddos it",
        )
        run = self.memory.get_run(run_id)
        self.assertEqual(run["status"], "refused")
        self.assertEqual(run["refusal_rule"], "PA-104")

    def test_history_and_stats(self):
        self.memory.record_refusal(
            objective="", scope_source="", targets=[], checks=[],
            rule_id="PA-101", evidence="",
        )
        run_id = self.memory.start_run(
            objective="", scope_source="s", targets=["https://a.test/"],
            checks=["headers"], estimate={},
        )
        self.memory.record_findings(run_id, [sample_finding()])
        history = self.memory.history()
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["findings_count"], 1)
        stats = self.memory.stats()
        self.assertEqual(stats["runs"], 2)
        self.assertEqual(stats["refused_runs"], 1)
        self.assertEqual(stats["findings"], 1)

    def test_findings_for_target(self):
        run_id = self.memory.start_run(
            objective="", scope_source="s", targets=["https://example.test/"],
            checks=["headers"], estimate={},
        )
        self.memory.record_findings(run_id, [sample_finding()])
        self.assertEqual(len(self.memory.findings_for_target("example.test")), 1)
        self.assertEqual(len(self.memory.findings_for_target("nope.test")), 0)

    def test_persistence_across_reopen(self):
        run_id = self.memory.start_run(
            objective="", scope_source="s", targets=["https://a.test/"],
            checks=[], estimate={},
        )
        self.memory.close()
        reopened = Memory(self.db_path)
        self.addCleanup(reopened.close)
        self.assertIsNotNone(reopened.get_run(run_id))

    def test_target_run_counts_increment(self):
        self.memory.touch_targets(["a.test"])
        self.memory.touch_targets(["a.test", "b.test"])
        stats = self.memory.stats()
        self.assertEqual(stats["known_targets"], 2)


if __name__ == "__main__":
    unittest.main()
