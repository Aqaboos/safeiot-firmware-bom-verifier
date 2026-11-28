"""Replay the official ROMFS evidence, digest control, and verifier abstention."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
RELEASE = HERE.parents[1]
WRONG_DIGEST = "fc3aec94b4b02dc6819db3e2d63bfd8055c9757fb350008538d4c1604aea4cb5"


def check_report(command, exit_code, expected_name):
    result = subprocess.run([sys.executable, *command], capture_output=True, text=True)
    if result.returncode != exit_code:
        raise RuntimeError(f"Expected exit {exit_code}, got {result.returncode}: {result.stderr}")
    actual = json.loads(result.stdout)
    expected = json.loads((HERE / expected_name).read_text(encoding="utf-8"))
    if actual != expected:
        raise ValueError(f"Output differs from {expected_name}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, help="Directory with the pinned upstream files")
    inputs = parser.parse_args().inputs
    checker = HERE / "verify_openmv_romfs.py"
    check_report([checker, inputs], 0, "openmv-romfs-evidence.json")
    check_report([checker, inputs, "--claim-sha256", WRONG_DIGEST], 1, "openmv-romfs-digest-control.json")

    with tempfile.TemporaryDirectory(prefix="safeiot-openmv-") as temporary:
        bundle = Path(temporary)
        for declaration in (RELEASE / "examples" / "clean").glob("*.cdx.json"):
            shutil.copyfile(declaration, bundle / declaration.name)
        with zipfile.ZipFile(inputs / "openmv-v4.8.1.zip") as archive:
            (bundle / "firmware.elf").write_bytes(archive.read("OPENMV4P/firmware.elf"))
        check_report([RELEASE / "verify.py", bundle], 1, "model-abstention-fixture-control.json")

    print("OpenMV official evidence and both controls matched all recorded results.")


if __name__ == "__main__":
    main()
