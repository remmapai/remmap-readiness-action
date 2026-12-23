"""Local tests for the composite action runner: lint mode, SARIF output, outputs and exit codes (offline mock server)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent.parent / "tests"))
import mock_server  # noqa: E402

FIX = ROOT / 'tests' / 'fixtures' / 'lint'


def run_action(cwd, **env):
    out = Path(cwd) / 'gh_output'
    out.write_text('')
    e = dict(os.environ, RC_ACTION_PATH=str(ROOT), GITHUB_OUTPUT=str(out), RC_TARGET='', RC_MODE='readiness')
    e.update({k: str(v) for k, v in env.items()})
    p = subprocess.run(['bash', str(ROOT / 'scripts' / 'action-run.sh')], env=e, capture_output=True, text=True, cwd=str(cwd))
    outputs = dict(line.split('=', 1) for line in out.read_text().splitlines() if '=' in line)
    return p.returncode, outputs, p.stdout + p.stderr


class ActionLintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(FIX, self.tmp / 'fixtures')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def sarif(self, outputs):
        return json.loads((self.tmp / outputs['sarif-file']).read_text())

    def test_clean_repo_passes(self):
        code, o, log = run_action(self.tmp, RC_MODE='lint', RC_PATH='fixtures/clean')
        self.assertEqual(code, 0, log)
        self.assertEqual(o['findings-count'], '0')
        self.assertEqual(o['passed'], 'true')
        self.assertEqual(o['sarif-file'], 'remmap.sarif')
        self.assertEqual(self.sarif(o)['version'], '2.1.0')

    def test_vulnerable_repo_fails_and_writes_sarif(self):
        code, o, log = run_action(self.tmp, RC_MODE='lint', RC_PATH='fixtures/vulnerable')
        self.assertEqual(code, 1, log)
        self.assertEqual(o['findings-count'], '15')
        self.assertEqual(o['passed'], 'false')
        doc = self.sarif(o)
        self.assertEqual(doc['version'], '2.1.0')
        uris = {loc['physicalLocation']['artifactLocation']['uri'] for r in doc['runs'] for res in r['results'] for loc in res.get('locations', [])}
        self.assertIn('fixtures/vulnerable/mcp.json', uris)
        self.assertIn('::error file=fixtures/vulnerable/mcp.json', log)
        counts = json.loads(o['lint-findings'])
        self.assertEqual(counts['critical'], 2)

    def test_fail_on_none_keeps_job_green(self):
        code, o, log = run_action(self.tmp, RC_MODE='lint', RC_PATH='fixtures/vulnerable', RC_FAIL_ON='none')
        self.assertEqual(code, 0, log)
        self.assertEqual(o['findings-count'], '15')

    def test_custom_sarif_path(self):
        code, o, log = run_action(self.tmp, RC_MODE='lint', RC_PATH='fixtures/clean', RC_SARIF_FILE='reports/custom.sarif')
        self.assertEqual(code, 0, log)
        self.assertEqual(o['sarif-file'], 'reports/custom.sarif')
        self.assertTrue((self.tmp / 'reports' / 'custom.sarif').exists())

    def test_bad_inputs_exit_2(self):
        self.assertEqual(run_action(self.tmp, RC_MODE='lint', RC_PATH='missing-dir')[0], 2)
        self.assertEqual(run_action(self.tmp, RC_MODE='lint', RC_PATH='fixtures/clean', RC_FAIL_ON='bogus')[0], 2)
        self.assertEqual(run_action(self.tmp, RC_MODE='bogus')[0], 2)


class ActionRemoteModes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.ep = mock_server.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(FIX, self.tmp / 'fixtures')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_existing_modes_still_work_and_emit_sarif(self):
        for mode, runs in (('readiness', 1), ('baseline', 1), ('both', 2)):
            code, o, log = run_action(self.tmp, RC_MODE=mode, RC_TARGET='example.com', RC_ENDPOINT=self.ep, RC_BASELINE_ENDPOINT=self.ep)
            self.assertEqual(code, 0, log)
            self.assertEqual(o['score'] if mode != 'baseline' else '72', '72')
            doc = json.loads((self.tmp / o['sarif-file']).read_text())
            self.assertEqual(doc['version'], '2.1.0')
            self.assertEqual(len(doc['runs']), runs)

    def test_all_mode_combines_checks(self):
        code, o, log = run_action(self.tmp, RC_MODE='all', RC_TARGET='example.com', RC_ENDPOINT=self.ep, RC_BASELINE_ENDPOINT=self.ep, RC_PATH='fixtures/vulnerable')
        self.assertEqual(code, 1, log)
        self.assertEqual(o['passed'], 'false')
        self.assertEqual(o['findings-count'], '17')
        doc = json.loads((self.tmp / o['sarif-file']).read_text())
        self.assertEqual(len(doc['runs']), 3)


if __name__ == '__main__':
    unittest.main()
