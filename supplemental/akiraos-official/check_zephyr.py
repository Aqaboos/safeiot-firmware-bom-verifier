"""Check the published Zephyr release label against native AkiraOS boot code."""
import argparse
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from verify import elf_sections, unique_json_object

STEM = "akiraos-v1.7.1-nrf54l15dk"
ELF_DIGEST = "de8f86393d1ce9b5cc4bba4d0441689ff6467051f83ca46afdb4abac3a77affc"
SBOM_DIGEST = "1953e1e973fee967cc1b2cb96df036b8236236d9282e9e818e8a9b271fb446bf"
MANIFEST_DIGEST = "cd5112a173334a04e32e6efc69713fe2fceecd629a5fb742def990c93a6ef22c"
BANNER = re.compile(rb"\*\*\* Booting Zephyr OS build (v[0-9]+\.[0-9]+\.[0-9]+) \*\*\*\n\x00")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def observe_banner(firmware):
    loaded = elf_sections(firmware)
    if not {"text", "rodata"} <= loaded.keys():
        return None
    elf = ELFFile(io.BytesIO(firmware))
    if elf.header.e_machine != "EM_ARM" or not elf.little_endian or elf.elfclass != 32:
        return None
    text_section = elf.get_section_by_name("text")
    rodata_section = elf.get_section_by_name("rodata")
    symbols = elf.get_section_by_name(".symtab")
    if symbols is None or not text_section["sh_flags"] & 4 or rodata_section["sh_flags"] & 5:
        return None
    candidates = symbols.get_symbol_by_name("boot_banner") or []
    if len(candidates) != 1:
        return None
    symbol = candidates[0]
    if (symbol["st_info"]["type"] != "STT_FUNC"
            or symbol["st_shndx"] != elf.get_section_index("text")
            or not symbol["st_value"] & 1):
        return None
    function_address = symbol["st_value"] & ~1
    text_offset, text = loaded["text"]
    start = function_address - text_section["sh_addr"]
    if start < 0 or symbol["st_size"] != 12 or start + 12 > len(text):
        return None
    instruction_offset = text_offset + start
    executable_loads = [
        segment for segment in elf.iter_segments()
        if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 1
        and segment["p_vaddr"] <= function_address
        and function_address + 12 <= segment["p_vaddr"] + segment["p_filesz"]
        and segment["p_offset"] <= instruction_offset
        and instruction_offset - segment["p_offset"] == function_address - segment["p_vaddr"]
    ]
    if len(executable_loads) != 1:
        return None

    # This ARM Thumb build loads the sole C string into argument r0 and tail
    # calls the print routine. Require these opcodes and an in-function literal.
    ldr, branch_first, branch_second = struct.unpack_from("<HHH", text, start)
    if ldr & 0xff00 != 0x4800 or branch_first & 0xf800 != 0xf000 or branch_second & 0xd000 != 0x9000:
        return None
    sign = (branch_first >> 10) & 1
    i1 = 1 ^ sign ^ ((branch_second >> 13) & 1)
    i2 = 1 ^ sign ^ ((branch_second >> 11) & 1)
    displacement = ((i1 << 23) | (i2 << 22) | ((branch_first & 0x3ff) << 12)
                    | ((branch_second & 0x7ff) << 1)) - (sign << 24)
    print_address = function_address + 6 + displacement
    printers = symbols.get_symbol_by_name("printk") or []
    if (len(printers) != 1 or printers[0]["st_info"]["type"] != "STT_FUNC"
            or printers[0]["st_shndx"] != symbol["st_shndx"]
            or printers[0]["st_value"] != (print_address | 1)
            or not 0 <= print_address - text_section["sh_addr"] < len(text)):
        return None
    literal_address = ((function_address + 4) & ~3) + 4 * (ldr & 0xff)
    if literal_address != function_address + 8:
        return None
    (banner_address,) = struct.unpack_from("<I", text, start + 8)
    data_offset, rodata = loaded["rodata"]
    banner_index = banner_address - rodata_section["sh_addr"]
    if not 0 <= banner_index < len(rodata):
        return None
    matches = list(BANNER.finditer(rodata))
    if len(matches) != 1 or matches[0].start() != banner_index:
        return None
    banner = matches[0]
    return {
        "version": banner[1].decode("ascii"),
        "section": "rodata",
        "file_offset": hex(data_offset + banner_index),
        "byte_length": len(banner[0]),
        "boot_banner_file_offset": hex(text_offset + start),
        "boot_banner_literal_file_offset": hex(text_offset + start + 8),
        "boot_banner_literal_value": hex(banner_address),
        "printk_virtual_address": hex(print_address),
    }


def check(claimed_version, observed):
    if observed is None:
        return "unverifiable"
    return "verified" if claimed_version == observed["version"] else "contradicted"


def evaluate(assets):
    firmware = (assets / f"{STEM}.elf").read_bytes()
    sbom = (assets / f"{STEM}.sbom.cdx.json").read_bytes()
    manifest_bytes = (assets / "SHA256SUMS-nrf54l15dk.txt").read_bytes()
    if sha256(manifest_bytes) != MANIFEST_DIGEST:
        raise ValueError("Publisher checksum list differs from the pinned release asset")
    manifest = manifest_bytes.decode("ascii")
    for suffix, payload, frozen_digest in (
        ("elf", firmware, ELF_DIGEST),
        ("sbom.cdx.json", sbom, SBOM_DIGEST),
    ):
        line = f"{frozen_digest}  {STEM}.{suffix}"
        if manifest.splitlines().count(line) != 1 or sha256(payload) != frozen_digest:
            raise ValueError(f"Publisher checksum mismatch for {STEM}.{suffix}")

    bom = json.loads(sbom, object_pairs_hook=unique_json_object)
    if (bom.get("bomFormat"), bom.get("specVersion")) != ("CycloneDX", "1.4"):
        raise ValueError("Expected original CycloneDX 1.4 publisher SBOM")
    positions = [
        index for index, item in enumerate(bom["components"])
        if item.get("type") == "library" and item.get("name") == "zephyr"
    ]
    if len(positions) != 1:
        raise ValueError("Expected one Zephyr publisher claim")
    index = positions[0]
    claim = bom["components"][index]["version"]
    observed = observe_banner(firmware)
    wrong_claim = "v4.3.1"
    return {
        "publisher_claim": {"json_pointer": f"/components/{index}/version", "name": "zephyr", "version": claim},
        "publisher_elf_sha256": ELF_DIGEST,
        "publisher_sbom_sha256": SBOM_DIGEST,
        "publisher_checksum_list_sha256": MANIFEST_DIGEST,
        "observed_firmware": observed,
        "status": check(claim, observed),
        "evaluator_authored_wrong_version_control": {
            "claimed_version": wrong_claim, "status": check(wrong_claim, observed),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path, help="directory with the three original nRF54L15 release files")
    result = evaluate(parser.parse_args().assets)
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
