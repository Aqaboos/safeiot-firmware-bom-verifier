"""Materialize matching and mismatching three-BOM Zephyr native bundles."""

import argparse
import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "supplemental" / "zephyr-native-inference"


def write_bundles(destination):
    for variant, ai_bom in (("matching", "matching"), ("mismatching", "mismatch")):
        bundle = destination / variant
        bundle.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(SOURCE / "zephyr-native.elf", bundle / "firmware.elf")
        manifest = SOURCE / f"{ai_bom}.aibom.cdx.json"
        shutil.copyfile(manifest, bundle / "aibom.cdx.json")
        envelope = json.loads(manifest.read_bytes())
        # Each BOM binds to the firmware. The two empty inventories make
        # no runtime identity, certificate, or trust claims.
        envelope["components"] = []
        for filename in ("sbom.cdx.json", "cbom.cdx.json"):
            (bundle / filename).write_text(json.dumps(envelope, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    write_bundles(parser.parse_args().destination)
