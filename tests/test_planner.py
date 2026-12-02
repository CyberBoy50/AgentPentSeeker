import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.planner import PlannerAgent, estimate_cost, requests_per_target
from agentpentseeker.rules import DEFAULT_CHECKS, SENSITIVE_PATHS
from agentpentseeker.scope import parse_target


class EstimateTest(unittest.TestCase):
    def test_https_all_checks_request_math(self):
        target = parse_target("https://example.test/")
        expected = 1 + 1 + len(SENSITIVE_PATHS) + 1 + 1 + 3 + 1
        self.assertEqual(requests_per_target(list(DEFAULT_CHECKS), target), expected)
        self.assertEqual(expected, 20)

    def test_http_target_skips_tls_and_variant(self):
        target = parse_target("http://example.test/")
        expected = 1 + len(SENSITIVE_PATHS) + 1 + 1 + 1
        self.assertEqual(requests_per_target(list(DEFAULT_CHECKS), target), expected)

    def test_headers_only_is_one_request(self):
        target = parse_target("https://example.test/")
        self.assertEqual(requests_per_target(["headers", "cookies"], target), 1)

    def test_two_targets_double_requests(self):
        targets = [parse_target("https://a.test/"), parse_target("https://b.test/")]
        estimate = estimate_cost(targets, list(DEFAULT_CHECKS))
        self.assertEqual(estimate.requests, 40)
        self.assertGreater(estimate.est_seconds, 0)

    def test_narration_local_is_free(self):
        estimate = estimate_cost([parse_target("https://a.test/")], ["headers"], narrate=True)
        self.assertEqual(estimate.llm_tokens, 1350)
        self.assertEqual(estimate.llm_cost_usd, 0.0)
        self.assertIn("local", estimate.llm_note)

    def test_narration_cloud_pricing(self):
        estimate = estimate_cost(
            [parse_target("https://a.test/")], ["headers"],
            narrate=True, llm_price_per_1k_tokens=2.0,
        )
        self.assertAlmostEqual(estimate.llm_cost_usd, 2.7)

    def test_no_narration_no_tokens(self):
        estimate = estimate_cost([parse_target("https://a.test/")], ["headers"])
        self.assertEqual(estimate.llm_tokens, 0)


class PlanTest(unittest.TestCase):
    def test_plan_has_all_agent_roles(self):
        plan = PlannerAgent().plan([parse_target("https://a.test/")], ["headers"])
        agents = {step["agent"] for step in plan.steps}
        self.assertEqual(agents, {"planner", "recon", "analyst", "reporter"})

    def test_plan_without_scope_blocks_active_checks(self):
        plan = PlannerAgent().plan([parse_target("https://a.test/")], ["headers"], scope=None)
        self.assertFalse(plan.active_checks_allowed)
        self.assertIsNone(plan.to_dict()["scope"])

    def test_plan_dict_shape(self):
        plan = PlannerAgent().plan(
            [parse_target("https://a.test/")], ["headers"], objective="headers review"
        )
        data = plan.to_dict()
        self.assertEqual(data["targets"], ["https://a.test/"])
        self.assertEqual(data["objective"], "headers review")
        self.assertEqual(data["estimate"]["estimated_requests"], 1)


if __name__ == "__main__":
    unittest.main()
