"""Run the main verifier and compare every result with the frozen labels."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

from prepare import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("verifier", type=Path)
    verifier = parser.parse_args().verifier.resolve(strict=True)
    expected = json.loads((ROOT / "reference-labels.json").read_bytes())
    total_checks = 0
    for case, labels in expected.items():
        bundle = ROOT / "cases" / case
        run = subprocess.run(
            [sys.executable, "-B", str(verifier), str(bundle)],
            text=True, capture_output=True,
        )
        wanted_exit = 3 if case == "correct" else 1
        if run.returncode != wanted_exit:
            raise SystemExit(f"{case}: exit {run.returncode}, expected {wanted_exit}\n{run.stderr}")
        result = json.loads(run.stdout)
        checks = result["checks"]
        observed = {check["rule"]: check["status"] for check in checks}
        if len(checks) != len(labels) or observed != labels:
            raise SystemExit(f"{case}: rule mismatch: {observed}")
        (bundle / "observed.json").write_text(run.stdout, encoding="utf-8")
        total_checks += len(checks)
        print(f"{case}: {len(checks)} checks matched, exit {wanted_exit}")
    print(f"{total_checks} checks and {len(expected)} exit codes matched")


if __name__ == "__main__":
    main()
