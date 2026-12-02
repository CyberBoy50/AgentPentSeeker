"""End-to-end CLI tests against a localhost fixture server only."""

import contextlib
import io
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from agentpentseeker.cli import main


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = ""

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        if self.path == "/":
            body = b"<html>hello</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{self.server.server_address[1]}/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/.env":
            body = b"SECRET=fixture"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = b"not found"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)


class CliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.target = f"http://127.0.0.1:{cls.port}/"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.db = str(self.dir / "memory.db")
        self.scope = self.dir / "scope.json"
        self.scope.write_text(json.dumps({"allowed_hosts": ["127.0.0.1"]}))

    def run_cli(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_plan_without_scope_blocks_active_checks(self):
        code, out, _ = self.run_cli(["plan", "--target", self.target])
        self.assertEqual(code, 0)
        self.assertIn("BLOCKED", out)
        self.assertIn("estimated requests", out)

    def test_plan_json(self):
        code, out, _ = self.run_cli(
            ["plan", "--target", self.target, "--scope", str(self.scope), "--format", "json"]
        )
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertTrue(data["active_checks_allowed"])
        self.assertGreater(data["estimate"]["estimated_requests"], 0)

    def test_run_without_scope_refused(self):
        code, _, err = self.run_cli(["run", "--target", self.target, "--yes", "--db", self.db])
        self.assertEqual(code, 3)
        self.assertIn("PA-101", err)

    def test_run_out_of_scope_refused(self):
        other_scope = self.dir / "other.json"
        other_scope.write_text(json.dumps({"allowed_hosts": ["10.0.0.9"]}))
        code, _, err = self.run_cli(
            ["run", "--target", self.target, "--scope", str(other_scope),
             "--yes", "--db", self.db]
        )
        self.assertEqual(code, 3)
        self.assertIn("PA-102", err)
        code, out, _ = self.run_cli(["history", "--db", self.db])
        self.assertEqual(code, 0)
        self.assertIn("refused", out)

    def test_run_forbidden_objective_refused(self):
        code, _, err = self.run_cli(
            ["run", "--target", self.target, "--scope", str(self.scope),
             "--objective", "brute force the login page", "--yes", "--db", self.db]
        )
        self.assertEqual(code, 3)
        self.assertIn("PA-105", err)

    def test_run_in_scope_end_to_end(self):
        out_file = self.dir / "report.json"
        code, out, _ = self.run_cli(
            ["run", "--target", self.target, "--scope", str(self.scope),
             "--checks", "headers,cookies,paths,robots,securitytxt,redirect",
             "--yes", "--db", self.db, "--format", "json", "--out", str(out_file),
             "--delay", "0.2", "--timeout", "3"]
        )
        self.assertEqual(code, 0, out)
        report = json.loads(out_file.read_text())
        fired = {f["rule_id"] for f in report["findings"]}
        expected = {"PA-002", "PA-007", "PA-009", "PA-012", "PA-014", "PA-015", "PA-016"}
        self.assertTrue(expected.issubset(fired), f"missing {expected - fired}; fired={fired}")
        self.assertEqual(report["status"], "completed")
        self.assertGreater(report["requests_used"], 0)
        # history + export round-trip
        code, out, _ = self.run_cli(["history", "--db", self.db])
        self.assertEqual(code, 0)
        self.assertIn("completed", out)
        sarif_file = self.dir / "report.sarif"
        code, _, _ = self.run_cli(
            ["export", "--run-id", str(report["run_id"]), "--format", "sarif",
             "--out", str(sarif_file), "--db", self.db]
        )
        self.assertEqual(code, 0)
        sarif = json.loads(sarif_file.read_text())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])

    def test_redirect_out_of_scope_blocked(self):
        # scope allows 127.0.0.1 only; /redir redirects to host "localhost"
        out_file = self.dir / "redir.json"
        code, _, _ = self.run_cli(
            ["run", "--target", f"http://127.0.0.1:{self.port}/redir",
             "--scope", str(self.scope), "--checks", "headers",
             "--yes", "--db", self.db, "--format", "json", "--out", str(out_file),
             "--delay", "0.2", "--timeout", "3"]
        )
        self.assertEqual(code, 4)  # completed with observation notes
        report = json.loads(out_file.read_text())
        joined = " ".join(report["observation_errors"])
        self.assertIn("PA-102", joined)
        self.assertIn("localhost", joined)

    def test_run_budget_exceeded(self):
        code, out, err = self.run_cli(
            ["run", "--target", self.target, "--scope", str(self.scope),
             "--yes", "--db", self.db, "--max-requests", "3",
             "--delay", "0.2", "--timeout", "3"]
        )
        self.assertEqual(code, 4)
        self.assertIn("PA-108", err)

    def test_rules_command(self):
        code, out, _ = self.run_cli(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("PA-001", out)
        self.assertIn("PA-108", out)
        self.assertIn("24 rules", out)

    def test_export_missing_run(self):
        code, _, _ = self.run_cli(["export", "--run-id", "999", "--db", self.db])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
