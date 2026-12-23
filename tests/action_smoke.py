"""Run scripts/action-run.sh against the local mock server and check outputs + exit codes."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import mock_server  # noqa: E402

srv, ep = mock_server.start()
fails = 0


def run(extra, **env):
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "gh_output"
        out.touch()
        e = dict(os.environ, RC_ACTION_PATH=str(ROOT), RC_ENDPOINT=ep, GITHUB_OUTPUT=str(out), RC_TARGET="example.com",
                 RC_SURFACE="auto", RC_MIN_SCORE="0", RC_FAIL_ON_BELOW="true", RC_COMMAND="audit")
        e.update(env)
        e.update(extra)
        p = subprocess.run(["bash", str(ROOT / "scripts" / "action-run.sh")], env=e, capture_output=True, text=True)
        outputs = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
        return p.returncode, outputs


def check(name, cond, detail=""):
    global fails
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond else f" :: {detail}"))
    if not cond:
        fails += 1


code, o = run({}, RC_MIN_SCORE="70")
check("audit passes min-score", code == 0 and all(o.get(k) == v for k, v in {"score": "72", "grade": "C", "passed": "true"}.items()), f"{code} {o}")
code, o = run({}, RC_MIN_SCORE="80")
check("audit below min-score fails", code == 1 and o.get("passed") == "false", f"{code} {o}")
code, o = run({}, RC_MIN_SCORE="80", RC_FAIL_ON_BELOW="false")
check("fail-on-below=false keeps job green", code == 0 and o.get("passed") == "false", f"{code} {o}")
code, o = run({}, RC_COMMAND="fix", RC_SURFACE="repo", RC_MIN_SCORE="50")
check("fix dry-run reports score", code == 0 and o.get("score") == "72", f"{code} {o}")
code, o = run({}, RC_TARGET="")
check("missing target exits 2", code == 2, f"{code} {o}")
mock_server.Handler.mode = "http500"
code, o = run({})
check("service error exits 2", code == 2, f"{code} {o}")
srv.shutdown()
print(f"action smoke: {6 - fails}/6 passed")
sys.exit(1 if fails else 0)
