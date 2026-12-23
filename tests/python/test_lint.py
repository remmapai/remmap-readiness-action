"""Offline tests for remmap-check lint and SARIF v2.1.0 output."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
FIX = ROOT / "tests" / "fixtures" / "lint"
sys.path.insert(0, str(ROOT / "python" / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import mock_server  # noqa: E402
from remmap_check import cli, lint  # noqa: E402


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.run(list(args))
    return code, out.getvalue(), err.getvalue()


class LintTests(unittest.TestCase):
    def test_clean_fixture_has_no_findings(self):
        r = lint.lint_path(str(FIX / "clean"))
        self.assertEqual(r["files_scanned"], 4)
        self.assertEqual(r["findings"], [])
        code, out, _ = run_cli("lint", str(FIX / "clean"))
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)

    def test_vulnerable_fixture_rules(self):
        r = lint.lint_path(str(FIX / "vulnerable"))
        ids = {f["rule_id"] for f in r["findings"]}
        for rid in ["RMM-A2A-001", "RMM-A2A-002", "RMM-A2A-003", "RMM-A2A-005", "RMM-A2A-006",
                    "RMM-MCP-001", "RMM-MCP-002", "RMM-MCP-003", "RMM-MCP-004",
                    "RMM-SKILL-001", "RMM-SKILL-002", "RMM-SKILL-003", "RMM-SKILL-004"]:
            self.assertIn(rid, ids)
        self.assertEqual(r["files_scanned"], 4)
        for f in r["findings"]:
            self.assertIn(f["rule_id"], lint.RULES)
            self.assertIn(f["severity"], lint.SEVERITIES)
            self.assertFalse(os.path.isabs(f["path"]))

    def test_findings_never_echo_secret_values(self):
        r = lint.lint_path(str(FIX / "vulnerable"))
        self.assertNotIn("abcdef123456789", json.dumps(r))

    def test_exit_codes_follow_fail_on(self):
        v = str(FIX / "vulnerable")
        self.assertEqual(run_cli("lint", v)[0], 1)
        self.assertEqual(run_cli("lint", v, "--fail-on", "critical")[0], 1)
        self.assertEqual(run_cli("lint", v, "--fail-on", "none")[0], 0)
        self.assertEqual(run_cli("lint", str(FIX / "clean"), "--fail-on", "low")[0], 0)
        self.assertEqual(run_cli("lint", str(FIX / "missing"))[0], 2)
        self.assertEqual(run_cli("lint", v, "--fail-on", "bogus")[0], 2)
        self.assertEqual(run_cli("lint", v, "--format", "xml")[0], 2)

    def test_medium_only_passes_default_but_fails_on_medium(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "mcp.json").write_text(json.dumps({"mcpServers": {"a": {"command": "npx", "args": ["-y", "unpinned-pkg"]}}}))
            self.assertEqual(run_cli("lint", d)[0], 0)
            self.assertEqual(run_cli("lint", d, "--fail-on", "medium")[0], 1)

    def test_sarif_output_is_valid_and_written(self):
        v = str(FIX / "vulnerable")
        code, out, _ = run_cli("lint", v, "--format", "sarif", "--fail-on", "none")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        self.assertEqual(lint.validate_sarif(doc), [])
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(doc["runs"][0]["tool"]["driver"]["name"], "RemMap")
        self.assertEqual(len(doc["runs"][0]["results"]), len(lint.lint_path(v)["findings"]))
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "remmap.sarif")
            code, out, err = run_cli("lint", v, "--format", "sarif", "--output", dest)
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertIn("finding(s)", err)
            self.assertEqual(lint.validate_sarif(json.loads(Path(dest).read_text())), [])

    def test_json_output(self):
        code, out, _ = run_cli("lint", str(FIX / "vulnerable"), "--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["tool"], "remmap-check lint")

    def test_single_file_and_list_rules(self):
        code, out, _ = run_cli("lint", str(FIX / "vulnerable" / "SKILL.md"), "--format", "json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["files_scanned"], 1)
        code, out, _ = run_cli("lint", "--list-rules")
        self.assertEqual(code, 0)
        self.assertEqual(len(lint.RULES), 20)
        for rid in lint.RULES:
            self.assertIn(rid, out)

    def test_deterministic(self):
        a = json.dumps(lint.lint_path(str(FIX / "vulnerable")), sort_keys=True)
        b = json.dumps(lint.lint_path(str(FIX / "vulnerable")), sort_keys=True)
        self.assertEqual(a, b)

    def test_symlinks_and_skipped_dirs_are_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "node_modules"))
            Path(d, "node_modules", "mcp.json").write_text('{"mcpServers": {"a": {"command": "bash"}}}')
            os.symlink(FIX / "vulnerable" / "SKILL.md", os.path.join(d, "SKILL.md"))
            self.assertEqual(lint.lint_path(d)["findings"], [])


class SarifForRemoteChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.ep = mock_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_audit_and_check_sarif(self):
        for cmd in ("audit", "check"):
            code, out, _ = run_cli(cmd, "example.com", "--format", "sarif", "--endpoint", self.ep)
            self.assertEqual(code, 0, out)
            doc = json.loads(out)
            self.assertEqual(lint.validate_sarif(doc), [])
            ids = [r["ruleId"] for r in doc["runs"][0]["results"]]
            self.assertIn("RMM-CHECK-llms-txt", ids)
            self.assertNotIn("RMM-CHECK-robots-txt", ids)

    def test_baseline_sarif(self):
        code, out, _ = run_cli("baseline", "example.com", "--format", "sarif", "--endpoint", self.ep)
        doc = json.loads(out)
        self.assertEqual(lint.validate_sarif(doc), [])
        self.assertIn(code, (0, 1))


if __name__ == "__main__":
    unittest.main()
