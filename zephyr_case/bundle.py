"""Bind the controlled declarations to the compiled Zephyr ELF."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path


def create_bundle(firmware, fixture, output):
    output.mkdir(exist_ok=True)
    digest = hashlib.sha256(firmware.read_bytes()).hexdigest()
    for name in ("sbom.cdx.json", "cbom.cdx.json", "aibom.cdx.json"):
        bom = json.loads((fixture / name).read_text())
        subject = bom["metadata"]["component"]
        subject.update(name="safeiot-zephyr-nrf52840dk-evidence", version="1.0.0",
                       hashes=[{"alg": "SHA-256", "content": digest}])
        (output / name).write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(firmware, output / "firmware.elf")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("firmware", type=Path)
    cli.add_argument("fixture", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    create_bundle(args.firmware, args.fixture, args.output)


if __name__ == "__main__":
    main()
