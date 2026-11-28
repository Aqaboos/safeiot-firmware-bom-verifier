"""End-to-end checks of the SafeIoT release gate contract."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from native_zephyr_bundles import write_bundles
from pipeline.gate import VERIFIER_TIMEOUT_SECONDS, run_gate
from verify import verify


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

    def assert_pipeline_error(self, report, exit_code=0):
        self.assert_pipeline_error_stdout(json.dumps(report), exit_code)

    def assert_pipeline_error_stdout(self, stdout, exit_code=0):
        response = subprocess.CompletedProcess([], exit_code, stdout, "verifier diagnostic\n")
        with patch("pipeline.gate.subprocess.run", return_value=response):
            code, decision = run_gate(Path("bundle"))
        self.assertEqual(code, 4)
        self.assertEqual(decision["status"], "pipeline_error")
        self.assertFalse(decision["release_allowed"])
        self.assertEqual(decision["verifier_exit_code"], exit_code)
        self.assertIsNone(decision["verifier_report"])
        self.assertIn("verifier diagnostic", decision["diagnostic"])

    def test_gate_recomputes_aggregate_status_from_each_check(self):
        report = verify(ROOT / "examples" / "clean")
        for outcome in ("contradicted", "unverifiable"):
            with self.subTest(outcome=outcome):
                report["checks"][0]["status"] = outcome
                self.assert_pipeline_error(report)

        report = verify(ROOT / "examples" / "mixed-release")
        self.assertIn("unverifiable", {check["status"] for check in report["checks"]})
        report["status"] = "unverifiable"
        self.assert_pipeline_error(report, exit_code=3)

    def test_gate_requires_each_profile_rule_exactly_once(self):
        report = verify(ROOT / "examples" / "clean")
        checks = report["checks"]
        for name, replacement in (
            ("missing", checks[:-1]),
            ("duplicate", checks[:-1] + checks[:1]),
            ("unknown", checks[:-1] + [{**checks[-1], "rule": "model.unknown"}]),
        ):
            with self.subTest(name=name):
                self.assert_pipeline_error({**report, "checks": replacement})

    def test_gate_blocks_malformed_check_entries(self):
        report = verify(ROOT / "examples" / "clean")
        check = report["checks"][0]
        for name, replacement in (
            ("non-object", None),
            ("missing evidence", {key: value for key, value in check.items() if key != "evidence"}),
            ("wrong rule type", {**check, "rule": []}),
            ("wrong status type", {**check, "status": {}}),
            ("unknown status", {**check, "status": "passed"}),
            ("wrong evidence type", {**check, "evidence": "firmware.elf"}),
            ("mismatched verified values", {**check, "observed": "different"}),
        ):
            with self.subTest(name=name):
                self.assert_pipeline_error({**report, "checks": [replacement, *report["checks"][1:]]})

    def test_gate_blocks_ambiguous_or_invalid_json(self):
        report = verify(ROOT / "examples" / "clean")
        valid_fields = json.dumps(report)[1:]
        self.assert_pipeline_error_stdout('{"status": "contradicted", ' + valid_fields)
        self.assert_pipeline_error_stdout('{"extra": NaN, ' + valid_fields)

    def test_gate_distinguishes_a_missing_verifier_from_invalid_input(self):
        response = subprocess.CompletedProcess([], 2, "", "python: can't open file 'verify.py'")
        with patch("pipeline.gate.subprocess.run", return_value=response):
            code, decision = run_gate(Path("bundle"))
        self.assertEqual(code, 4)
        self.assertEqual(decision["status"], "pipeline_error")
        self.assertFalse(decision["release_allowed"])
        self.assertIn("can't open file", decision["diagnostic"])

    def test_gate_blocks_when_the_verifier_times_out(self):
        for stderr in (None, b"partial diagnostic\n", "partial diagnostic\n"):
            with self.subTest(stderr=stderr):
                timeout = subprocess.TimeoutExpired([], VERIFIER_TIMEOUT_SECONDS, stderr=stderr)
                with patch("pipeline.gate.subprocess.run", side_effect=timeout) as run:
                    code, decision = run_gate(Path("bundle"))
                self.assertEqual(run.call_args.kwargs["timeout"], 120)
                self.assertEqual(code, 4)
                self.assertEqual(decision["status"], "pipeline_error")
                self.assertFalse(decision["release_allowed"])
                self.assertIsNone(decision["verifier_exit_code"])
                self.assertIsNone(decision["verifier_report"])
                diagnostic = "Verifier timed out after 120 seconds"
                if stderr is not None:
                    diagnostic += ": partial diagnostic"
                self.assertEqual(decision["diagnostic"], diagnostic)
