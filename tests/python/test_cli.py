"""Offline unit tests for the Python remmap-check client (mock HTTP server)."""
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
sys.path.insert(0, str(ROOT / "python" / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import mock_server  # noqa: E402
from remmap_check import RemmapError, audit, fix, init_surface, safe_write_files  # noqa: E402
from remmap_check import cli  # noqa: E402


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.run(list(args))
    return code, out.getvalue(), err.getvalue()


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.ep = mock_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        mock_server.Handler.mode = "normal"
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()


class TestAudit(Base):
    def test_sdk_audit(self):
        r = audit("example.com", endpoint=self.ep)
        self.assertEqual(r["score"], 72)
        self.assertEqual(self.srv.requests[-1][0], "/api/audit")

    def test_cli_human(self):
        code, out, _ = run_cli("audit", "example.com", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        self.assertIn("Score: 72/100", out)
        self.assertIn("Grade: C", out)

    def test_json_deterministic(self):
        c1, o1, _ = run_cli("audit", "example.com", "--json", "--endpoint", self.ep)
        c2, o2, _ = run_cli("audit", "example.com", "--json", "--endpoint", self.ep)
        self.assertEqual((c1, c2), (0, 0))
        self.assertEqual(o1, o2)
        d = json.loads(o1)
        self.assertEqual(d["grade"], "C")
        self.assertEqual(list(d.keys()), sorted(d.keys()))

    def test_min_score_pass_and_fail(self):
        code, out, _ = run_cli("audit", "example.com", "--json", "--min-score", "70", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["passed"])
        code, out, _ = run_cli("audit", "example.com", "--json", "--min-score", "80", "--endpoint", self.ep)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["passed"])
        code, out, _ = run_cli("audit", "example.com", "--min-score", "80", "--endpoint", self.ep)
        self.assertEqual(code, 1)
        self.assertIn("FAIL", out)

    def test_min_score_invalid(self):
        for bad in ("abc", "150", "-1"):
            code, _, _ = run_cli("audit", "example.com", "--min-score", bad, "--endpoint", self.ep)
            self.assertEqual(code, 2, bad)

    def test_errors_exit_2(self):
        code, out, err = run_cli("audit", "localhost", "--json", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        self.assertIn("HTTP 400", err)
        code, _, err = run_cli("audit", "example.com", "--endpoint", "http://127.0.0.1:9", "--timeout", "2")
        self.assertEqual(code, 2)
        self.assertIn("network error", err)
        code, _, _ = run_cli("audit", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        code, _, _ = run_cli()
        self.assertEqual(code, 2)
        code, _, _ = run_cli("bogus")
        self.assertEqual(code, 2)

    def test_server_error(self):
        mock_server.Handler.mode = "http500"
        code, _, err = run_cli("audit", "example.com", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        self.assertIn("HTTP 500", err)

    def test_module_entry(self):
        import subprocess
        env = dict(os.environ, PYTHONPATH=str(ROOT / "python" / "src"))
        p = subprocess.run([sys.executable, "-m", "remmap_check", "audit", "example.com", "--json", "--min-score", "90", "--endpoint", self.ep], capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 1)
        self.assertEqual(json.loads(p.stdout)["score"], 72)


class TestFixInit(Base):
    def test_sdk_fix_and_init(self):
        p = fix("example.com", surface="repo", endpoint=self.ep)
        self.assertEqual(len(p["files"]), 3)
        s = init_surface("mcp", name="demo", endpoint=self.ep)
        self.assertEqual(self.srv.requests[-1][1]["surface"], "mcp")
        self.assertEqual(self.srv.requests[-1][1]["name"], "demo")
        self.assertNotIn("target", self.srv.requests[-1][1])
        self.assertEqual(s["mode"], "starter")

    def test_fix_no_write_lists_files(self):
        code, out, _ = run_cli("fix", "example.com", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        self.assertIn("AGENTS.md", out)
        self.assertIn("No files written", out)
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_fix_write(self):
        dest = self.dir / "out"
        code, out, _ = run_cli("fix", "example.com", "--surface", "repo", "--write", str(dest), "--json", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertEqual([w["status"] for w in d["written"]], ["written"] * 3)
        self.assertEqual((dest / "AGENTS.md").read_text(), "# AGENTS.md\n")
        self.assertTrue((dest / ".well-known" / "mcp.json").exists())
        self.assertEqual(self.srv.requests[-1][1]["surface"], "repo")

    def test_fix_dry_run_writes_nothing(self):
        dest = self.dir / "dry"
        code, out, _ = run_cli("fix", "example.com", "--write", str(dest), "--dry-run", "--json", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertTrue(d["dry_run"])
        self.assertTrue(all(w["status"] == "would-write" for w in d["written"]))
        self.assertFalse(dest.exists())

    def test_no_overwrite(self):
        dest = self.dir / "keep"
        dest.mkdir()
        (dest / "AGENTS.md").write_text("mine")
        code, out, _ = run_cli("fix", "example.com", "--write", str(dest), "--no-overwrite", "--json", "--endpoint", self.ep)
        self.assertEqual(code, 0)
        self.assertEqual((dest / "AGENTS.md").read_text(), "mine")
        self.assertEqual(json.loads(out)["written"][0]["status"], "skipped-exists")

    def test_init_dry_run_json(self):
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            code, out, _ = run_cli("init", "--surface", "repo", "--dry-run", "--json", "--endpoint", self.ep)
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0)
        d = json.loads(out)
        self.assertEqual(d["plan"]["surface"], "repo")
        self.assertEqual(list(self.dir.iterdir()), [])

    def test_init_writes_cwd_by_default(self):
        cwd = os.getcwd()
        os.chdir(self.dir)
        try:
            code, _, _ = run_cli("init", "--surface", "a2a", "--name", "n", "--description", "d", "--endpoint", self.ep)
        finally:
            os.chdir(cwd)
        self.assertEqual(code, 0)
        self.assertTrue((self.dir / "AGENTS.md").exists())
        self.assertEqual(self.srv.requests[-1][1]["description"], "d")

    def test_bad_surface(self):
        code, _, _ = run_cli("fix", "example.com", "--surface", "nope", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        code, _, _ = run_cli("init", "--surface", "nope", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        with self.assertRaises(RemmapError):
            fix(None, surface="nope", endpoint=self.ep)

    def test_fix_website_requires_target(self):
        code, _, _ = run_cli("fix", "--surface", "website", "--endpoint", self.ep)
        self.assertEqual(code, 2)


class TestPathSafety(Base):
    def test_traversal_from_server_rejected_atomically(self):
        mock_server.Handler.mode = "evil"
        dest = self.dir / "safe"
        code, out, err = run_cli("fix", "example.com", "--write", str(dest), "--json", "--endpoint", self.ep)
        self.assertEqual(code, 2)
        self.assertIn("unsafe", err)
        self.assertFalse((self.dir / "escape.md").exists())
        self.assertFalse((dest / "ok.md").exists())

    def test_unsafe_paths(self):
        dest = self.dir / "d"
        for bad in ["../x", "a/../../x", "/etc/passwd", "..", "a/..", "C:\\x", "\\\\srv\\share", ".git/config", "sub/.git/hooks/x", "", "a\x00b"]:
            with self.assertRaises(RemmapError, msg=bad):
                safe_write_files([{"path": bad, "content": "x"}], str(dest))
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), [])

    def test_symlink_escape(self):
        dest = self.dir / "d"
        dest.mkdir()
        outside = self.dir / "outside"
        outside.mkdir()
        (dest / "link").symlink_to(outside, target_is_directory=True)
        with self.assertRaises(RemmapError):
            safe_write_files([{"path": "link/pwn.md", "content": "x"}], str(dest))
        self.assertFalse((outside / "pwn.md").exists())
        victim = outside / "victim.md"
        victim.write_text("orig")
        (dest / "f.md").symlink_to(victim)
        with self.assertRaises(RemmapError):
            safe_write_files([{"path": "f.md", "content": "x"}], str(dest))
        self.assertEqual(victim.read_text(), "orig")

    def test_nested_ok(self):
        dest = self.dir / "d"
        res = safe_write_files([{"path": "./a/b/c.txt", "content": "hi"}], str(dest))
        self.assertEqual(res, [{"path": "./a/b/c.txt", "status": "written"}])
        self.assertEqual((dest / "a" / "b" / "c.txt").read_text(), "hi")


class TestThinClient(unittest.TestCase):
    def test_no_runtime_dependencies(self):
        text = (ROOT / "python" / "pyproject.toml").read_text()
        self.assertIn("dependencies = []", text)

    def test_no_scoring_logic_in_client(self):
        banned = ["points_lost", "weight", "WEIGHTS", "threshold", "def score", "grade_for", "GRADE_BANDS"]
        for f in (ROOT / "python" / "src" / "remmap_check").glob("*.py"):
            src = f.read_text()
            for b in banned:
                self.assertNotIn(b, src, f"{f.name} contains {b}")


if __name__ == "__main__":
    unittest.main()
