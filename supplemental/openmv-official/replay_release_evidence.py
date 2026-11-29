"""Replay local software, crypto capability and model claims for OpenMV v4.8.1."""

import argparse
import io
import json
from pathlib import Path
import re
import struct
import zipfile

from elftools.elf.elffile import ELFFile

from verify_openmv_romfs import BOARD, MODEL, evaluate as evaluate_model, sha256

RELEASE_VERSION = "3.6.2"
SHA256_SYMBOL = "mbedtls_sha256"
SHA256_ALGORITHM = "SHA-256"


class EvidenceUnavailable(Exception):
    pass


def flash_range(elf, binary, address, size):
    """Correlate one ELF range with identical bytes in the publisher flash binary."""
    candidates = [
        segment for segment in elf.iter_segments(type="PT_LOAD")
        if segment["p_memsz"] and address < segment["p_vaddr"] + segment["p_memsz"]
        and segment["p_vaddr"] < address + size
    ]
    if len(candidates) != 1:
        raise EvidenceUnavailable("Address range has no unique load mapping")
    segment = candidates[0]
    relative = address - segment["p_vaddr"]
    if not (0 <= relative < relative + size <= segment["p_filesz"]):
        raise EvidenceUnavailable("Address range is not file-backed")
    flash_base = min(
        item["p_paddr"] for item in elf.iter_segments(type="PT_LOAD") if item["p_filesz"]
    )
    flash_offset = segment["p_paddr"] - flash_base + relative
    elf_offset = segment["p_offset"] + relative
    elf.stream.seek(elf_offset)
    content = elf.stream.read(size)
    if not 0 <= flash_offset <= len(binary) - size:
        raise EvidenceUnavailable("Corresponding range is unavailable in the flash binary")
    if len(content) != size or binary[flash_offset:flash_offset + size] != content:
        raise EvidenceUnavailable("ELF range does not agree with the distributed flash binary")
    return content, {
        "address": address,
        "elf_offset": elf_offset,
        "flash_offset": flash_offset,
        "length": size,
        "sha256": sha256(content),
    }


def symbol_range(elf, binary, name, kind):
    table = elf.get_section_by_name(".symtab")
    symbols = table.get_symbol_by_name(name) if table is not None else None
    if not symbols or len(symbols) != 1:
        raise EvidenceUnavailable(f"Missing or ambiguous ELF symbol {name}")
    [symbol] = symbols
    if symbol["st_info"]["type"] != kind or not isinstance(symbol["st_shndx"], int):
        raise EvidenceUnavailable(f"Expected defined {kind} ELF symbol {name}")
    address = symbol["st_value"]
    section = elf.get_section(symbol["st_shndx"])
    if kind == "STT_FUNC":
        address &= ~1  # ARM ELF Thumb state flag
        if not section["sh_flags"] & 0x4:  # SHF_EXECINSTR
            raise EvidenceUnavailable(f"Function {name} is outside executable sections")
    size = symbol["st_size"]
    if not (section["sh_addr"] <= address < address + size <= section["sh_addr"] + section["sh_size"]):
        raise EvidenceUnavailable(f"ELF symbol {name} is outside its section")
    content, evidence = flash_range(elf, binary, address, size)
    return content, {"symbol": name, **evidence}


def software_version(elf, binary):
    content, object_range = symbol_range(elf, binary, "mbedtls_version_obj", "STT_OBJECT")
    if len(content) != 16:
        raise EvidenceUnavailable("Unexpected MicroPython string object size")
    _, _, length, pointer = struct.unpack("<4I", content)
    if not 0 < length <= 64:
        raise EvidenceUnavailable("Unexpected MicroPython version string length")
    version, version_range = flash_range(elf, binary, pointer, length + 1)
    match = re.fullmatch(rb"Mbed TLS (\d+\.\d+\.\d+)\x00", version)
    if not match:
        raise EvidenceUnavailable("Unexpected Mbed TLS version string")
    return match[1].decode("ascii"), [object_range, version_range]


def crypto_capability(elf, binary):
    _, evidence = symbol_range(elf, binary, SHA256_SYMBOL, "STT_FUNC")
    return SHA256_ALGORITHM, [evidence]


def compare(claim, observe, elf, binary):
    try:
        value, evidence = observe(elf, binary)
    except EvidenceUnavailable as unavailable:
        return {"claimed": claim, "status": "unverifiable", "reason": str(unavailable)}
    return {
        "claimed": claim,
        "observed": value,
        "status": "verified" if claim == value else "contradicted",
        "evidence": evidence,
    }


def evaluate(inputs, control):
    wrong_model = "fc3aec94b4b02dc6819db3e2d63bfd8055c9757fb350008538d4c1604aea4cb5"
    archive_bytes = (inputs / "openmv-v4.8.1.zip").read_bytes()
    model = evaluate_model(inputs, wrong_model if control == "model" else None, archive_bytes=archive_bytes)
    with zipfile.ZipFile(io.BytesIO(archive_bytes)) as release:
        elf_bytes = release.read(f"{BOARD}/firmware.elf")
        binary = release.read(f"{BOARD}/firmware.bin")
    elf = ELFFile(io.BytesIO(elf_bytes))
    version = "3.6.3" if control == "software" else RELEASE_VERSION
    algorithm = "SHA-512" if control == "crypto" else SHA256_ALGORITHM
    flash = b"" if control == "missing-flash-evidence" else binary
    return {
        "archive_sha256": model["archive_sha256"],
        "board": BOARD,
        "control": control,
        "firmware_elf_sha256": model["firmware_elf_sha256"],
        "firmware_bin_sha256": sha256(binary),
        "software.mbedtls_version": compare(version, software_version, elf, flash),
        "crypto.mbedtls_sha256_algorithm": compare(algorithm, crypto_capability, elf, flash),
        "ai.packaged_model_digest": {
            "name": MODEL,
            "claimed": model["compared_sha256"],
            "observed": model["model_sha256"],
            "status": model["status"],
            "evidence": {
                "member": model["member"],
                "member_sha256": model["member_sha256"],
                "offset": model["model_file_offset"],
                "length": model["model_length"],
            },
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, help="Directory with the pinned upstream files")
    parser.add_argument("--control", choices=("software", "crypto", "model", "missing-flash-evidence"))
    args = parser.parse_args()
    report = evaluate(args.inputs, args.control)
    print(json.dumps(report, indent=2))
    statuses = {record["status"] for record in report.values() if isinstance(record, dict)}
    if "contradicted" in statuses:
        return 1
    return 3 if "unverifiable" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
