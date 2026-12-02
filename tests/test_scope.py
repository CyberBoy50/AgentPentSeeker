import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.scope import Refusal, load_scope, parse_target


class ScopeFileTest(unittest.TestCase):
    def _write(self, content: str, suffix: str = ".json") -> Path:
        handle = tempfile.NamedTemporaryFile("w", suffix=suffix, delete=False)
        handle.write(content)
        handle.close()
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def test_json_scope_parsing(self):
        path = self._write(json.dumps({
            "allowed_hosts": ["example.test", "*.lab.example.test", "10.0.0.5"],
            "allowed_cidrs": ["192.168.10.0/24"],
        }))
        scope = load_scope(path)
        self.assertIn("example.test", scope.hosts)
        self.assertEqual(len(scope.cidrs), 1)

    def test_text_scope_parsing_with_comments(self):
        path = self._write("# lab scope\nexample.test\n\n10.0.0.0/24  # lan\n", ".txt")
        scope = load_scope(path)
        self.assertTrue(scope.allows_host("example.test"))
        self.assertTrue(scope.allows_host("10.0.0.7"))

    def test_exact_host_allowed_other_refused(self):
        path = self._write(json.dumps({"allowed_hosts": ["example.test"]}))
        scope = load_scope(path)
        self.assertTrue(scope.allows_host("example.test"))
        self.assertFalse(scope.allows_host("other.test"))
        self.assertFalse(scope.allows_host("sub.example.test"))

    def test_wildcard_matches_subdomain_not_apex(self):
        path = self._write(json.dumps({"allowed_hosts": ["*.lab.example.test"]}))
        scope = load_scope(path)
        self.assertTrue(scope.allows_host("app.lab.example.test"))
        self.assertFalse(scope.allows_host("lab.example.test"))
        self.assertFalse(scope.allows_host("example.test"))

    def test_ip_inside_and_outside_cidr(self):
        path = self._write(json.dumps({"allowed_cidrs": ["192.168.10.0/24"]}))
        scope = load_scope(path)
        self.assertTrue(scope.allows_host("192.168.10.9"))
        self.assertFalse(scope.allows_host("192.168.11.9"))

    def test_hostname_resolved_into_cidr(self):
        path = self._write(json.dumps({"allowed_cidrs": ["192.168.10.0/24"]}))
        scope = load_scope(path)
        resolver = lambda host: ["192.168.10.44"]  # noqa: E731
        self.assertTrue(scope.allows_host("internal.test", resolve=True, resolver=resolver))
        self.assertFalse(scope.allows_host("internal.test", resolve=False, resolver=resolver))

    def test_oversized_cidr_refused_pa103(self):
        path = self._write(json.dumps({"allowed_cidrs": ["10.0.0.0/16"]}))
        with self.assertRaises(Refusal) as ctx:
            load_scope(path)
        self.assertEqual(ctx.exception.rule_id, "PA-103")

    def test_missing_scope_file_refused_pa101(self):
        with self.assertRaises(Refusal) as ctx:
            load_scope("/nonexistent/scope.json")
        self.assertEqual(ctx.exception.rule_id, "PA-101")

    def test_empty_scope_refused_pa101(self):
        path = self._write(json.dumps({"allowed_hosts": []}))
        with self.assertRaises(Refusal) as ctx:
            load_scope(path)
        self.assertEqual(ctx.exception.rule_id, "PA-101")

    def test_invalid_json_scope_refused(self):
        path = self._write("{not json")
        with self.assertRaises(Refusal) as ctx:
            load_scope(path)
        self.assertEqual(ctx.exception.rule_id, "PA-101")


class ParseTargetTest(unittest.TestCase):
    def test_bare_host_defaults_to_https(self):
        target = parse_target("example.test")
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.port, 443)
        self.assertEqual(target.url, "https://example.test/")

    def test_explicit_port_and_path(self):
        target = parse_target("http://127.0.0.1:8080/app")
        self.assertEqual(target.port, 8080)
        self.assertEqual(target.url, "http://127.0.0.1:8080/app")
        self.assertTrue(target.is_ip)

    def test_bad_scheme_rejected(self):
        with self.assertRaises(ValueError):
            parse_target("ftp://example.test/")


if __name__ == "__main__":
    unittest.main()
