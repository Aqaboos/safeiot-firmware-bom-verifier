"""Run the SafeIoT verifier and emit a JSON release gate decision."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


VERIFIER = Path(__file__).resolve().parents[1] / "verify.py"
VERIFIER_TIMEOUT_SECONDS = 120
REPORT_STATUSES = {0: "verified", 1: "contradicted", 3: "unverifiable"}
STATUS_PRIORITY = ("contradicted", "unverifiable", "verified")
PROFILE_RULES = {
    "software.firmware_binding": "sbom.cdx.json",
    "crypto.firmware_binding": "cbom.cdx.json",
    "model.firmware_binding": "aibom.cdx.json",
    "software.embedded_runtime_metadata": "sbom.cdx.json",
    "crypto.certificate_fingerprint": "cbom.cdx.json",
    "model.digest": "aibom.cdx.json",
    "cross.model_runtime_metadata": "aibom.cdx.json",
    "cross.model_signer": "aibom.cdx.json",
}
CHECK_FIELDS = {"rule", "status", "claim", "observed", "evidence", "declaration"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate report field {key!r}")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def report_matches_profile(report, status):
    if not isinstance(report, dict) or report.get("status") != status:
        return False
    digest = report.get("firmware_sha256")
    checks = report.get("checks")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        return False
    if not isinstance(checks, list) or len(checks) != len(PROFILE_RULES):
        return False

    seen = set()
    statuses = set()
    for check in checks:
        if not isinstance(check, dict) or not CHECK_FIELDS <= check.keys():
            return False
        rule = check["rule"]
        outcome = check["status"]
        if not isinstance(rule, str) or rule not in PROFILE_RULES or rule in seen:
            return False
        if outcome not in STATUS_PRIORITY or check["declaration"] != PROFILE_RULES[rule]:
            return False

        claim, observed, evidence = check["claim"], check["observed"], check["evidence"]
        for value in (claim, observed):
            if value is None or isinstance(value, str):
                continue
            if (rule != "software.embedded_runtime_metadata" or not isinstance(value, list)
                    or len(value) != 2 or any(part is not None and not isinstance(part, str) for part in value)):
                return False
        if evidence is not None and not isinstance(evidence, dict):
            return False
        if outcome == "verified" and (observed is None or claim != observed or not evidence):
            return False
        seen.add(rule)
        statuses.add(outcome)

    return status == next(outcome for outcome in STATUS_PRIORITY if outcome in statuses)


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
            timeout=VERIFIER_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        diagnostic = f"Verifier timed out after {VERIFIER_TIMEOUT_SECONDS} seconds"
        stderr = error.stderr or ""
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        stderr = stderr.strip()
        decision["diagnostic"] = f"{diagnostic}: {stderr}" if stderr else diagnostic
        return 4, decision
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
            report = json.loads(result.stdout, object_pairs_hook=unique_object, parse_constant=reject_constant)
        except (ValueError, RecursionError):
            report = None
        if report_matches_profile(report, status):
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
