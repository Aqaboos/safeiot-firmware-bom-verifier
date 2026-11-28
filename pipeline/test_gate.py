"""End-to-end checks of the SafeIoT release gate contract."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from native_zephyr_bundles import write_bundles
from pipeline.gate import run_gate


ROOT = Path(__file__).resolve().parents[1]


class GateTests(unittest.TestCase):
    def test_gate_runs_verifier_and_reports_each_outcome(self):
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            write_bundles(work / "native zephyr")
            cases = (
                (ROOT / "examples" / "clean", 0, "verified"),
                (ROOT / "examples" / "mixed-release", 1, "contradicted"),
                (work / "missing bundle", 2, "invalid_input"),
                (work / "native zephyr" / "matching", 3, "unverifiable"),
            )
            for bundle, code, status in cases:
                with self.subTest(status=status):
                    result = subprocess.run(
                        [sys.executable, str(ROOT / "pipeline" / "gate.py"), str(bundle)],
                        cwd=work, capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertEqual(result.stderr, "")
                    decision = json.loads(result.stdout)
                    self.assertEqual(decision["status"], status)
                    self.assertEqual(decision["verifier_exit_code"], code)
                    self.assertIs(decision["release_allowed"], code == 0)
                    if code == 2:
                        self.assertIsNone(decision["verifier_report"])
                        self.assertIn("error", decision["diagnostic"])
                    else:
                        verifier = subprocess.run(
                            [sys.executable, str(ROOT / "verify.py"), str(bundle)],
                            capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(verifier.returncode, code)
                        self.assertEqual(decision["verifier_report"], json.loads(verifier.stdout))

    def test_gate_blocks_an_inconsistent_verifier_response(self):
        report = '{"status": "contradicted", "checks": [{"status": "contradicted"}]}'
        response = subprocess.CompletedProcess([], 0, report, "")
        with patch("pipeline.gate.subprocess.run", return_value=response):
            code, decision = run_gate(Path("bundle"))
        self.assertEqual(code, 4)
        self.assertEqual(decision["status"], "pipeline_error")
        self.assertFalse(decision["release_allowed"])
        self.assertEqual(decision["verifier_exit_code"], 0)
        self.assertIsNone(decision["verifier_report"])

    def test_gate_distinguishes_a_missing_verifier_from_invalid_input(self):
        response = subprocess.CompletedProcess([], 2, "", "python: can't open file 'verify.py'")
        with patch("pipeline.gate.subprocess.run", return_value=response):
            code, decision = run_gate(Path("bundle"))
        self.assertEqual(code, 4)
        self.assertEqual(decision["status"], "pipeline_error")
        self.assertFalse(decision["release_allowed"])
        self.assertIn("can't open file", decision["diagnostic"])
