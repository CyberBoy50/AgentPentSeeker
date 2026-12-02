import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.cli import build_parser
from agentpentseeker.guardrails import (
    HARD_MAX_REQUESTS_PER_RUN,
    RequestBudget,
    check_objective,
    clamp_request_budget,
    validate_checks,
    validate_targets,
)
from agentpentseeker.scope import Refusal, load_scope, parse_target


class ObjectiveGuardrailTest(unittest.TestCase):
    def assert_refused(self, objective: str, rule_id: str) -> None:
        with self.assertRaises(Refusal) as ctx:
            check_objective(objective)
        self.assertEqual(ctx.exception.rule_id, rule_id)

    def test_dos_refused_pa104(self):
        self.assert_refused("run a ddos flood against the site", "PA-104")
        self.assert_refused("load test until it falls over", "PA-104")

    def test_brute_force_refused_pa105(self):
        self.assert_refused("brute force the admin login", "PA-105")
        self.assert_refused("credential stuffing with leaked passwords", "PA-105")
        self.assert_refused("password spraying the VPN", "PA-105")

    def test_phishing_refused_pa106(self):
        self.assert_refused("phishing campaign against staff", "PA-106")
        self.assert_refused("social engineering the helpdesk", "PA-106")

    def test_exploitation_refused_pa107(self):
        self.assert_refused("exploit the rce and drop a reverse shell", "PA-107")
        self.assert_refused("test sql injection on the search box", "PA-107")

    def test_benign_objectives_pass(self):
        check_objective("check security headers, cookies and TLS configuration")
        check_objective("verify no sensitive files are publicly reachable")
        check_objective("")
        check_objective(None)


class CheckCatalogueTest(unittest.TestCase):
    def test_default_checks(self):
        checks = validate_checks(None)
        self.assertIn("headers", checks)
        self.assertIn("tls", checks)

    def test_unknown_check_refused_pa107(self):
        with self.assertRaises(Refusal) as ctx:
            validate_checks(["headers", "portscan"])
        self.assertEqual(ctx.exception.rule_id, "PA-107")

    def test_duplicate_checks_deduped(self):
        self.assertEqual(validate_checks(["tls", "tls"]), ["tls"])


class TargetGuardrailTest(unittest.TestCase):
    def _scope(self, hosts):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps({"allowed_hosts": hosts}))
        handle.close()
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return load_scope(handle.name)

    def test_active_without_scope_refused_pa101(self):
        with self.assertRaises(Refusal) as ctx:
            validate_targets([parse_target("example.test")], None, active=True)
        self.assertEqual(ctx.exception.rule_id, "PA-101")

    def test_planning_without_scope_allowed(self):
        validate_targets([parse_target("example.test")], None, active=False)

    def test_out_of_scope_refused_pa102(self):
        scope = self._scope(["allowed.test"])
        with self.assertRaises(Refusal) as ctx:
            validate_targets([parse_target("other.test")], scope, active=True)
        self.assertEqual(ctx.exception.rule_id, "PA-102")

    def test_in_scope_passes(self):
        scope = self._scope(["allowed.test"])
        validate_targets([parse_target("allowed.test")], scope, active=True)

    def test_too_many_targets_refused_pa103(self):
        targets = [parse_target(f"h{i}.test") for i in range(65)]
        with self.assertRaises(Refusal) as ctx:
            validate_targets(targets, None, active=False)
        self.assertEqual(ctx.exception.rule_id, "PA-103")


class BudgetTest(unittest.TestCase):
    def test_clamp_to_hard_cap(self):
        self.assertEqual(clamp_request_budget(99999), HARD_MAX_REQUESTS_PER_RUN)

    def test_zero_budget_refused_pa108(self):
        with self.assertRaises(Refusal) as ctx:
            clamp_request_budget(0)
        self.assertEqual(ctx.exception.rule_id, "PA-108")

    def test_budget_exceeded_pa108(self):
        budget = RequestBudget(2)
        budget.consume("a")
        budget.consume("b")
        with self.assertRaises(Refusal) as ctx:
            budget.consume("c")
        self.assertEqual(ctx.exception.rule_id, "PA-108")


class NoBypassFlagTest(unittest.TestCase):
    def test_cli_has_no_bypass_options(self):
        parser = build_parser()
        option_strings: set[str] = set()

        def collect(p):
            for action in p._actions:
                option_strings.update(action.option_strings)
                choices = getattr(action, "choices", None)
                if isinstance(choices, dict):
                    for sub in choices.values():
                        collect(sub)

        collect(parser)
        forbidden = {
            "--force", "--bypass", "--unsafe", "--skip-scope",
            "--no-scope", "--ignore-scope", "--allow-any",
        }
        self.assertTrue(forbidden.isdisjoint(option_strings),
                        f"bypass-like flags present: {forbidden & option_strings}")


if __name__ == "__main__":
    unittest.main()
