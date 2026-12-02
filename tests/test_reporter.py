import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.analyst import Finding
from agentpentseeker.ollama import OllamaNarrator, template_summary
from agentpentseeker.reporter import build_report, summarize, to_json, to_sarif, to_text


def sample_findings() -> list[Finding]:
    return [
        Finding("PA-012", "https://example.test/", "high",
                "Sensitive path publicly reachable",
                "GET /.env returned HTTP 200", "Remove the file.", "paths"),
        Finding("PA-002", "https://example.test/", "medium",
                "Missing Content-Security-Policy header",
                "Content-Security-Policy header absent", "Serve a CSP.", "headers"),
    ]


def sample_report() -> dict:
    return build_report(
        run_id=7,
        status="completed",
        plan_dict={"targets": ["https://example.test/"], "checks": ["paths", "headers"]},
        findings=sample_findings(),
        requests_used=20,
        narration="Two findings need attention.",
        narration_source="template",
    )


class ReportTest(unittest.TestCase):
    def test_json_report_structure(self):
        data = json.loads(to_json(sample_report()))
        self.assertEqual(data["tool"], "AgentPentSeeker")
        self.assertEqual(data["run_id"], 7)
        self.assertEqual(data["summary"]["total_findings"], 2)
        self.assertEqual(data["summary"]["severity_counts"]["high"], 1)
        self.assertTrue(all(f["evidence"] for f in data["findings"]))

    def test_sarif_structure(self):
        sarif = to_sarif(sample_report())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", sarif["$schema"])
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "AgentPentSeeker")
        rule_ids = {r["id"] for r in driver["rules"]}
        self.assertEqual(rule_ids, {"PA-012", "PA-002"})
        self.assertEqual(len(run["results"]), 2)
        for result in run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
            self.assertIn(result["level"], ("error", "warning", "note"))
            uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "https://example.test/")
            self.assertTrue(result["properties"]["evidence"])

    def test_sarif_level_mapping(self):
        sarif = to_sarif(sample_report())
        levels = {r["ruleId"]: r["level"] for r in sarif["runs"][0]["results"]}
        self.assertEqual(levels["PA-012"], "error")
        self.assertEqual(levels["PA-002"], "warning")

    def test_sarif_empty_findings(self):
        report = build_report(
            run_id=1, status="completed",
            plan_dict={"targets": ["https://a.test/"]},
            findings=[], requests_used=1,
        )
        sarif = to_sarif(report)
        self.assertEqual(sarif["runs"][0]["results"], [])
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["rules"], [])

    def test_text_report(self):
        text = to_text(sample_report())
        self.assertIn("[PA-012]", text)
        self.assertIn("GET /.env returned HTTP 200", text)
        self.assertIn("AUTHORISED USE ONLY", text)

    def test_summary_counts(self):
        summary = summarize(sample_findings(), ["https://example.test/"])
        self.assertEqual(summary["severity_counts"]["medium"], 1)
        self.assertEqual(summary["severity_counts"]["critical"], 0)


class FakeOllamaResponse:
    def __init__(self, payload: dict):
        self._data = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class OllamaTest(unittest.TestCase):
    def summary(self):
        return summarize(sample_findings(), ["https://example.test/"])

    def test_fallback_when_ollama_unreachable(self):
        def failing_opener(request, timeout=None):
            raise urllib.error.URLError("connection refused")

        narrator = OllamaNarrator(opener=failing_opener)
        text, used_llm = narrator.narrate(self.summary())
        self.assertFalse(used_llm)
        self.assertIn("2 finding(s)", text)

    def test_narration_success(self):
        narrator = OllamaNarrator(
            opener=lambda request, timeout=None: FakeOllamaResponse(
                {"response": "Fix the exposed .env file first."}
            )
        )
        text, used_llm = narrator.narrate(self.summary())
        self.assertTrue(used_llm)
        self.assertEqual(text, "Fix the exposed .env file first.")

    def test_empty_llm_reply_falls_back(self):
        narrator = OllamaNarrator(
            opener=lambda request, timeout=None: FakeOllamaResponse({"response": "  "})
        )
        text, used_llm = narrator.narrate(self.summary())
        self.assertFalse(used_llm)
        self.assertTrue(text)

    def test_template_summary_no_findings(self):
        text = template_summary(summarize([], ["https://a.test/"]))
        self.assertIn("No issues were detected", text)
        self.assertIn("not a guarantee", text)


if __name__ == "__main__":
    unittest.main()
