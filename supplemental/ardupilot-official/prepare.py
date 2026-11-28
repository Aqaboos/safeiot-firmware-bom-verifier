"""Prepare local declaration controls for an unmodified upstream ELF."""

import base64
import hashlib
import json
from pathlib import Path
import shutil
import zlib


ROOT = Path(__file__).parent
FIRMWARE = ROOT / "arducopter-heli.elf"
EXPECTED_DIGEST = "93e0dd91ab3d201c5763be556360dcc19e3ff1e73b174fcf2815c1b091805da2"
PINNED_FILES = {
    "arducopter-heli.elf": EXPECTED_DIGEST,
    "arducopter-heli.apj": "1c147e88c71052aa22d03423df0614dd919944ba1f532054299468fc0ea33fd8",
    "firmware-version.txt": "ecbdc476ebee5c2c63e3e650990358538ae060089139768d71b4e6830d7d6d3f",
    "git-version.txt": "91b0a201ad3e0a7de47fcd544cd2dabbe6a3cbf104e9e0ccbb7ae09e09b29b1f",
}
FILES = ("sbom", "cbom", "aibom")
BINDING_RULES = ("software.firmware_binding", "crypto.firmware_binding", "model.firmware_binding")
PROFILE_RULES = (
    "software.embedded_runtime_metadata",
    "crypto.certificate_fingerprint",
    "model.digest",
    "cross.model_runtime_metadata",
    "cross.model_signer",
)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def main():
    for name, digest in PINNED_FILES.items():
        actual = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        if actual != digest:
            raise SystemExit(f"{name}: SHA-256 mismatch ({actual})")
    elf = FIRMWARE.read_bytes()
    apj = json.loads((ROOT / "arducopter-heli.apj").read_bytes())
    image = zlib.decompress(base64.b64decode(apj["image"]))
    assert len(image) == apj["image_size"] == 1_559_908
    assert apj["summary"] == "CUAVv5" and apj["git_identity"] == "d9c5097c"
    # GNU readelf identifies startup at file offset 0x8000, the flash
    # segment end at 0x183bdc, and .data's range at 0x192200.
    # APJ pads the gap after constructors and the gap before .data with ff.
    before_gap = elf[0x8000:0x8298]
    after_gap = elf[0x82A0:0x183BDC]
    data = elf[0x192200:0x193384]
    assert image == before_gap + b"\xff" * 8 + after_gap + b"\xff" * 4 + data
    apj_check = {
        "board_id": apj["board_id"],
        "git_identity": apj["git_identity"],
        "decoded_bytes": len(image),
        "decoded_sha256": hashlib.sha256(image).hexdigest(),
        "alignment_padding_bytes": 12,
        "equal_elf_file_bytes": len(before_gap) + len(after_gap) + len(data),
    }
    if apj_check != json.loads((ROOT / "apj-check.json").read_bytes()):
        raise SystemExit("APJ comparison differs from the recorded comparison")

    wrong_digest = "8" + EXPECTED_DIGEST[1:]
    labels = {}
    for case, changed in [("correct", None), *[(f"wrong-{bom}", bom) for bom in FILES]]:
        bundle = ROOT / "cases" / case
        bundle.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(FIRMWARE, bundle / "firmware.elf")
        labels[case] = {rule: "unverifiable" for rule in PROFILE_RULES}
        for bom, rule in zip(FILES, BINDING_RULES, strict=True):
            labels[case][rule] = "contradicted" if bom == changed else "verified"
            dump(bundle / f"{bom}.cdx.json", {
                "bomFormat": "CycloneDX",
                "specVersion": "1.7",
                "version": 1,
                "metadata": {"component": {
                    "type": "firmware",
                    "name": "ArduCopter CUAVv5-heli",
                    "version": "4.7.3",
                    "hashes": [{
                        "alg": "SHA-256",
                        "content": wrong_digest if bom == changed else EXPECTED_DIGEST,
                    }],
                }},
            })
    if labels != json.loads((ROOT / "reference-labels.json").read_bytes()):
        raise SystemExit("Generated case labels differ from the frozen reference labels")


if __name__ == "__main__":
    main()
