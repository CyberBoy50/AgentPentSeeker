import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fakes import FakeTransport, good_tls, make_response

from agentpentseeker.analyst import AnalystAgent
from agentpentseeker.guardrails import RequestBudget
from agentpentseeker.recon import ReconAgent
from agentpentseeker.rules import DEFAULT_CHECKS, SENSITIVE_PATHS
from agentpentseeker.scope import parse_target

CHECKS = list(DEFAULT_CHECKS)
BASE = "https://example.test/"
ORIGIN = "https://example.test"


def insecure_transport() -> FakeTransport:
    transport = FakeTransport()
    transport.responses[BASE] = make_response(
        BASE,
        headers={"Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/7.4.3"},
        body="<html>hello</html>",
        set_cookies=["session=abc123; Path=/"],
    )
    transport.responses["http://example.test/"] = make_response(
        "http://example.test/", body="plain http content"
    )
    transport.responses[ORIGIN + "/.env"] = make_response(ORIGIN + "/.env", body="SECRET=1")
    transport.responses[ORIGIN + "/admin"] = make_response(ORIGIN + "/admin", body="admin")
    transport.responses[ORIGIN + "/backup/"] = make_response(
        ORIGIN + "/backup/", body="<title>Index of /backup</title>"
    )
    transport.responses[ORIGIN + "/robots.txt"] = make_response(
        ORIGIN + "/robots.txt", body="User-agent: *\nDisallow: /admin\nDisallow: /backup\n"
    )
    tls = good_tls()
    tls.not_after = datetime.now(timezone.utc) - timedelta(days=2)
    tls.version = "TLSv1.1"
    tls.verify_ok = False
    tls.verify_error = "certificate has expired"
    transport.tls["example.test"] = tls
    from agentpentseeker.transport import BannerInfo
    transport.banners["example.test"] = BannerInfo(
        host="example.test", port=443, banner="SSH-2.0-OpenSSH_8.9"
    )
    return transport


def clean_transport() -> FakeTransport:
    transport = FakeTransport()
    transport.responses[BASE] = make_response(
        BASE,
        headers={
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Server": "cloudflare",
        },
        body="<html>hello</html>",
        set_cookies=["session=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"],
    )
    transport.responses["http://example.test/"] = make_response(
        "http://example.test/", status=301, final_url=BASE
    )
    transport.responses[ORIGIN + "/robots.txt"] = make_response(
        ORIGIN + "/robots.txt", body="User-agent: *\nDisallow: /search\n"
    )
    transport.responses[ORIGIN + "/.well-known/security.txt"] = make_response(
        ORIGIN + "/.well-known/security.txt", body="Contact: mailto:security@example.test"
    )
    return transport


class AnalystTest(unittest.TestCase):
    def run_assessment(self, transport):
        target = parse_target(BASE)
        observations = ReconAgent(transport).run([target], CHECKS)
        return AnalystAgent().analyze(observations, CHECKS)

    def test_insecure_target_fires_expected_rules(self):
        findings = self.run_assessment(insecure_transport())
        fired = {f.rule_id for f in findings}
        expected = {
            "PA-001", "PA-002", "PA-003", "PA-004", "PA-005",
            "PA-006", "PA-007", "PA-008", "PA-009", "PA-010",
            "PA-011", "PA-012", "PA-013", "PA-014", "PA-015", "PA-016",
        }
        self.assertTrue(expected.issubset(fired), f"missing: {expected - fired}")

    def test_every_finding_carries_evidence(self):
        findings = self.run_assessment(insecure_transport())
        self.assertTrue(findings)
        for finding in findings:
            self.assertTrue(finding.evidence.strip(), finding.rule_id)
            self.assertTrue(finding.remediation.strip(), finding.rule_id)

    def test_sensitive_path_severities(self):
        findings = self.run_assessment(insecure_transport())
        by_evidence = {f.evidence: f for f in findings if f.rule_id == "PA-012"}
        env = [f for e, f in by_evidence.items() if "/.env" in e]
        admin = [f for e, f in by_evidence.items() if "/admin" in e]
        self.assertEqual(env[0].severity, "high")
        self.assertEqual(admin[0].severity, "info")

    def test_expired_cert_is_critical(self):
        findings = self.run_assessment(insecure_transport())
        expired = [f for f in findings if f.rule_id == "PA-010" and "expired" in f.evidence]
        self.assertTrue(expired)
        self.assertEqual(expired[0].severity, "critical")

    def test_clean_target_has_no_findings(self):
        findings = self.run_assessment(clean_transport())
        self.assertEqual(findings, [], f"unexpected findings: {findings}")

    def test_cert_expiring_soon_medium(self):
        transport = clean_transport()
        transport.tls["example.test"] = good_tls(days=10)
        findings = self.run_assessment(transport)
        pa010 = [f for f in findings if f.rule_id == "PA-010"]
        self.assertEqual(len(pa010), 1)
        self.assertEqual(pa010[0].severity, "medium")
        self.assertIn("days left", pa010[0].evidence)

    def test_findings_sorted_by_severity(self):
        findings = self.run_assessment(insecure_transport())
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        ranks = [order[f.severity] for f in findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_duplicate_observations_deduped(self):
        target = parse_target(BASE)
        transport = insecure_transport()
        observations = ReconAgent(transport).run([target], CHECKS)
        findings = AnalystAgent().analyze(observations + observations, CHECKS)
        keys = [(f.rule_id, f.target, f.evidence) for f in findings]
        self.assertEqual(len(keys), len(set(keys)))


class ReconBudgetTest(unittest.TestCase):
    def test_budget_stop_keeps_partial_observation(self):
        transport = FakeTransport(budget=RequestBudget(3))
        transport.responses[BASE] = make_response(BASE, body="hi")
        target = parse_target(BASE)
        observations = ReconAgent(transport).run([target], CHECKS)
        self.assertEqual(len(observations), 1)
        self.assertTrue(any(e.startswith("PA-108") for e in observations[0].errors))
        # base fetch completed before the stop
        self.assertIsNotNone(observations[0].base)

    def test_recon_only_contacts_target_host(self):
        transport = insecure_transport()
        target = parse_target(BASE)
        ReconAgent(transport).run([target], CHECKS)
        for call in transport.calls:
            self.assertIn("example.test", call)

    def test_path_probes_match_fixed_list(self):
        transport = FakeTransport()
        target = parse_target(BASE)
        ReconAgent(transport).run([target], ["paths"])
        probed = [c for c in transport.calls if c.startswith(ORIGIN)]
        self.assertEqual(len(probed), len(SENSITIVE_PATHS) + 1)  # + base fetch


if __name__ == "__main__":
    unittest.main()
