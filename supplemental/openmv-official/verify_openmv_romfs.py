import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile


BOARD = "OPENMV4P"
MODEL = "fomo_face_detection.tflite"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_vint(image, offset, end):
    value = 0
    for _ in range(24):
        if offset >= end:
            raise ValueError("Truncated ROMFS integer")
        current = image[offset]
        offset += 1
        value = (value << 7) | (current & 0x7F)
        if not (current & 0x80):
            return value, offset
    raise ValueError("Excessive ROMFS integer size")


def extract_romfs(image):
    kind, offset = read_vint(image, 0, len(image))
    length, offset = read_vint(image, offset, len(image))
    if kind != 0x14A6B1 or offset != 16 or offset + length != len(image):
        raise ValueError("Unexpected OpenMV ROMFS header")
    members = {}
    while offset < len(image):
        kind, offset = read_vint(image, offset, len(image))
        length, offset = read_vint(image, offset, len(image))
        end = offset + length
        if kind != 5 or end > len(image):
            raise ValueError("Unexpected OpenMV ROMFS entry")
        name_length, offset = read_vint(image, offset, end)
        name_end = offset + name_length
        if name_end > end:
            raise ValueError("Truncated OpenMV ROMFS name")
        name = image[offset:name_end].decode("ascii")
        data_kind, offset = read_vint(image, name_end, end)
        length, offset = read_vint(image, offset, end)
        if data_kind != 2 or offset + length != end or name in members:
            raise ValueError("Malformed or ambiguous OpenMV ROMFS file")
        members[name] = (offset, image[offset:end])
        offset = end
    return members


def evaluate(inputs, claimed_digest=None, *, archive_bytes=None):
    manifest = (inputs / "romfs.json").read_bytes()
    source_model = (inputs / MODEL).read_bytes()
    if archive_bytes is None:
        archive_bytes = (inputs / "openmv-v4.8.1.zip").read_bytes()
    archive_hash = sha256(archive_bytes)
    if archive_hash != "02e415575caac4730ef6a47113267f1b7153fe0337845adf4cd8b4cfd0c9528d":
        raise ValueError("Archive differs from release SHA-256")
    if sha256(manifest) != "bf26ac614f29f00ee1ac58d36936d295c8550be853081f8424d1da7dfa485332":
        raise ValueError("Publisher manifest differs from pinned source")
    if sha256(source_model) != "fc3aec94b4b02dc6819db3e2d63bfd8055c9757fb350008538d4c1604aea4cb4":
        raise ValueError("Reference model differs from pinned source")
    declarations = [
        e for e in json.loads(manifest)["0"]["entries"]
        if e["type"] == "tflite" and e["path"] == "{TOP}/lib/models/" + MODEL
    ]
    if len(declarations) != 1:
        raise ValueError("No unique upstream model declaration")
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as release:
        members = release.namelist()
        romfs = release.read(BOARD + "/romfs0.img")
        elf = release.read(BOARD + "/firmware.elf")
    if len(elf) < 20 or elf[:6] != b"\x7fELF\x01\x01" or int.from_bytes(elf[18:20], "little") != 40:
        raise ValueError("Expected the pinned little-endian ARM ELF32")
    offset, model = extract_romfs(romfs)[MODEL]
    if model != source_model or model[4:8] != b"TFL3":
        raise ValueError("ROMFS model differs from publisher reference")
    if offset % declarations[0]["alignment"]:
        raise ValueError("ROMFS model alignment differs from publisher manifest")
    report = {
        "archive_sha256": archive_hash,
        "archive_bom_or_manifest_candidates": [
            name for name in members if "bom" in name.lower() or "manifest" in name.lower()
        ],
        "board": BOARD,
        "declaration": declarations[0],
        "manifest_sha256": sha256(manifest),
        "reference_model_sha256": sha256(source_model),
        "member": BOARD + "/romfs0.img",
        "member_sha256": sha256(romfs),
        "model_file_offset": offset,
        "model_length": len(model),
        "model_sha256": sha256(model),
        "firmware_elf_sha256": sha256(elf),
        "firmware_elf_machine": int.from_bytes(elf[18:20], "little"),
        "firmware_elf_exact_model_occurrences": elf.count(model),
    }
    claim_sha256 = claimed_digest or report["reference_model_sha256"]
    if not re.fullmatch(r"[0-9a-fA-F]{64}", claim_sha256):
        raise ValueError("Claimed SHA-256 must be 64 hexadecimal characters")
    claim_sha256 = claim_sha256.lower()
    report["compared_sha256"] = claim_sha256
    report["digest_source"] = "local control" if claimed_digest else "tagged publisher model bytes"
    report["status"] = "verified" if claim_sha256 == report["model_sha256"] else "contradicted"
    return report


def main():
    parser = argparse.ArgumentParser(description="Compare OpenMV OPENMV4P ROMFS model evidence.")
    parser.add_argument("inputs", type=Path, help="Directory with the pinned upstream files")
    parser.add_argument("--claim-sha256", help="Supply a local digest control")
    args = parser.parse_args()
    report = evaluate(args.inputs, args.claim_sha256)
    print(json.dumps(report, indent=2))
    return 0 if report["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
