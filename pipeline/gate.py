"""Run the SafeIoT verifier and emit a JSON release gate decision."""

import argparse
import json
from pathlib import Path
import subprocess
import sys


VERIFIER = Path(__file__).resolve().parents[1] / "verify.py"
REPORT_STATUSES = {0: "verified", 1: "contradicted", 3: "unverifiable"}


def run_gate(bundle):
    decision = {
        "status": "pipeline_error",
        "release_allowed": False,
        "verifier_exit_code": None,
        "verifier_report": None,
        "diagnostic": None,
    }
    try:
        result = subprocess.run(
            [sys.executable, "-X", "utf8", str(VERIFIER), "--", str(bundle)],
            capture_output=True, encoding="utf-8", errors="replace", check=False,
        )
    except OSError as error:
        decision["diagnostic"] = f"Could not start verifier: {error}"
        return 4, decision

    code = result.returncode
    decision["verifier_exit_code"] = code
    decision["diagnostic"] = result.stderr.strip() or None
    if code == 2 and not result.stdout.strip() and result.stderr.startswith("error:"):
        decision["status"] = "invalid_input"
        return code, decision

    status = REPORT_STATUSES.get(code)
    if status is not None:
        try:
            report = json.loads(result.stdout)
        except ValueError:
            report = None
        if (isinstance(report, dict) and report.get("status") == status
                and isinstance(report.get("checks"), list) and report["checks"]):
            decision.update(status=status, release_allowed=code == 0, verifier_report=report)
            return code, decision

    diagnostic = f"Unexpected verifier result (exit {code})"
    if decision["diagnostic"]:
        diagnostic += f": {decision['diagnostic']}"
    decision["diagnostic"] = diagnostic
    return 4, decision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path, help="Directory containing the firmware ELF and three BOMs")
    args = parser.parse_args()
    code, decision = run_gate(args.bundle)
    print(json.dumps(decision, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
