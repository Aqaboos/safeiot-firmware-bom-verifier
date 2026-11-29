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
RELEASE_RULES = ("software.mbedtls_version", "crypto.mbedtls_sha256_algorithm", "ai.packaged_model_digest")


def run_report(command, exit_code):
    result = subprocess.run([sys.executable, *command], capture_output=True, text=True)
    if result.returncode != exit_code:
        raise RuntimeError(f"Expected exit {exit_code}, got {result.returncode}: {result.stderr}")
    return json.loads(result.stdout)


def read_report(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


def check_report(command, exit_code, expected_name):
    if run_report(command, exit_code) != read_report(expected_name):
        raise ValueError(f"Output differs from {expected_name}")


def check_offline_abstention():
    firmware = (RELEASE / "zephyr_case" / "arm-bundle" / "firmware.elf").read_bytes()
    model_section = b".safebom.model\0"
    if firmware.count(model_section) != 1:
        raise ValueError("Expected one model section name in the bundled ARM ELF")
    # Keep the section bytes and layout intact while forcing the named-symbol fallback.
    firmware = firmware.replace(model_section, b".safebom.other\0")
    with tempfile.TemporaryDirectory(prefix="safeiot-openmv-offline-") as temporary:
        bundle = Path(temporary)
        for declaration in (RELEASE / "examples" / "clean").glob("*.cdx.json"):
            shutil.copyfile(declaration, bundle / declaration.name)
        (bundle / "firmware.elf").write_bytes(firmware)
        actual = run_report([RELEASE / "verify.py", bundle], 1)

    expected = read_report("model-abstention-fixture-control.json")
    actual_model = [check for check in actual["checks"] if check["rule"] == "model.digest"]
    expected_model = [check for check in expected["checks"] if check["rule"] == "model.digest"]
    if len(actual_model) != 1 or actual_model != expected_model:
        raise ValueError(f"ARM model abstention differs from the OpenMV record: {actual_model!r}")
    print("ARM model abstention matched the recorded OpenMV model check.")


def check_release_controls(inputs):
    checker = HERE / "replay_release_evidence.py"
    check_report([checker, inputs], 0, "release-evidence.json")
    controls = (
        ("software", 1, ("contradicted", "verified", "verified")),
        ("crypto", 1, ("verified", "contradicted", "verified")),
        ("model", 1, ("verified", "verified", "contradicted")),
        ("missing-flash-evidence", 3, ("unverifiable", "unverifiable", "verified")),
    )
    for control, exit_code, expected in controls:
        actual = run_report([checker, inputs, "--control", control], exit_code)
        statuses = tuple(actual[rule]["status"] for rule in RELEASE_RULES)
        if statuses != expected:
            raise ValueError(f"{control} expected {expected}, got {statuses}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("inputs", nargs="?", type=Path, help="Directory with pinned upstream files")
    mode.add_argument("--offline-abstention", action="store_true", help="Use the bundled ARM ELF")
    args = parser.parse_args()
    if args.offline_abstention:
        check_offline_abstention()
        return

    inputs = args.inputs
    checker = HERE / "verify_openmv_romfs.py"
    check_report([checker, inputs], 0, "openmv-romfs-evidence.json")
    check_report([checker, inputs, "--claim-sha256", WRONG_DIGEST], 1, "openmv-romfs-digest-control.json")
    check_release_controls(inputs)

    with tempfile.TemporaryDirectory(prefix="safeiot-openmv-") as temporary:
        bundle = Path(temporary)
        for declaration in (RELEASE / "examples" / "clean").glob("*.cdx.json"):
            shutil.copyfile(declaration, bundle / declaration.name)
        with zipfile.ZipFile(inputs / "openmv-v4.8.1.zip") as archive:
            (bundle / "firmware.elf").write_bytes(archive.read("OPENMV4P/firmware.elf"))
        check_report([RELEASE / "verify.py", bundle], 1, "model-abstention-fixture-control.json")

    print("OpenMV publisher evidence and local controls matched all recorded results.")


if __name__ == "__main__":
    main()
