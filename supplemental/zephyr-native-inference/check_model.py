"""Check a single CycloneDX model claim against the Zephyr native_sim ELF."""

import argparse
import hashlib
import io
import json
import sys
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

RELEASE = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(RELEASE))
from schema import check_schema

MAX_ADDRESS = 1 << 64


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def claim_hash(component):
    values = [item["content"].lower() for item in component.get("hashes", [])
              if item["alg"] == "SHA-256"]
    require(len(values) == 1 and len(values[0]) == 64,
            "each selected component must have exactly one SHA-256 claim")
    return values[0]


def claims(document):
    check_schema(document, "AI-BOM")
    require(document["specVersion"] == "1.7", "expected CycloneDX 1.7")
    firmware = document.get("metadata", {}).get("component", {})
    require(firmware.get("type") == "firmware" and "components" not in firmware,
            "metadata must identify firmware without subcomponents")
    components = document.get("components", [])
    require(len(components) == 1 and components[0]["type"] == "machine-learning-model"
            and "bom-ref" in components[0] and "components" not in components[0],
            "expected exactly one top-level model with a bom-ref and no subcomponents")
    return claim_hash(firmware), claim_hash(components[0]), components[0]["bom-ref"]


def locate_model(data):
    elf = ELFFile(io.BytesIO(data))
    require(elf.elfclass == 64 and elf.little_endian and elf["e_type"] == "ET_EXEC"
            and elf["e_machine"] == "EM_X86_64", "expected x86-64 little-endian ET_EXEC")
    require(elf["e_ehsize"] == 64 and elf["e_phentsize"] == 56 and elf["e_shentsize"] == 64
            and 0 < elf["e_phnum"] < 0xffff and 0 < elf["e_shnum"] < 0xff00
            and 0 < elf["e_shstrndx"] < elf["e_shnum"], "unsupported ELF table layout")
    for offset, count, size in ((elf["e_phoff"], elf["e_phnum"], 56),
                                (elf["e_shoff"], elf["e_shnum"], 64)):
        require(64 <= offset <= len(data) - count * size, "ELF table outside file")

    tables = [section for section in elf.iter_sections()
              if section["sh_type"] == "SHT_SYMTAB"]
    require(len(tables) == 1 and tables[0].name == ".symtab", "expected one static symbol table")
    table = tables[0]
    require(table["sh_entsize"] == 24 and table["sh_size"] % 24 == 0
            and table["sh_offset"] + table["sh_size"] <= len(data),
            "invalid static symbol table range")
    require(0 < table["sh_link"] < elf["e_shnum"], "invalid symbol string table index")
    strings = elf.get_section(table["sh_link"])
    require(strings is not None and strings["sh_type"] == "SHT_STRTAB"
            and strings["sh_offset"] + strings["sh_size"] <= len(data),
            "invalid symbol string table range")
    matches = table.get_symbol_by_name("g_model") or []
    require(len(matches) == 1, "expected one g_model symbol")
    model = matches[0]
    index = model["st_shndx"]
    require(model["st_info"]["type"] == "STT_OBJECT" and isinstance(index, int)
            and 0 < index < elf["e_shnum"], "g_model must be a defined object")
    section = elf.get_section(index)
    require(section.name == ".rodata" and section["sh_type"] == "SHT_PROGBITS"
            and section["sh_flags"] & 0x2 and not section["sh_flags"] & 0x801,
            "g_model must be in allocated, uncompressed, read-only .rodata")
    start, size = model["st_value"], model["st_size"]
    delta = start - section["sh_addr"]
    offset = section["sh_offset"] + delta
    require(size >= 8 and start + size <= MAX_ADDRESS
            and 0 <= delta <= section["sh_size"] - size
            and section["sh_offset"] + section["sh_size"] <= len(data),
            "g_model range must fit in file-backed .rodata")

    overlaps = []
    for segment in elf.iter_segments(type="PT_LOAD"):
        base, memsz = segment["p_vaddr"], segment["p_memsz"]
        file_start, filesz = segment["p_offset"], segment["p_filesz"]
        require(filesz <= memsz and file_start + filesz <= len(data)
                and base + memsz <= MAX_ADDRESS, "invalid PT_LOAD bounds")
        alignment = segment["p_align"]
        require(alignment in (0, 1) or (alignment & (alignment - 1) == 0
                and base % alignment == file_start % alignment), "invalid PT_LOAD alignment")
        if memsz and start < base + memsz and base < start + size:
            overlaps.append(segment)
    require(len(overlaps) == 1, "g_model requires one overlapping PT_LOAD")
    segment = overlaps[0]
    load_delta = start - segment["p_vaddr"]
    require(load_delta == offset - segment["p_offset"]
            and 0 <= load_delta <= segment["p_filesz"] - size,
            "PT_LOAD must map all g_model bytes at the declared offset")
    require(segment["p_flags"] & 4 and not segment["p_flags"] & 2,
            "g_model PT_LOAD must be readable and non-writable")
    model_bytes = data[offset:offset + size]
    require(model_bytes[4:8] == b"TFL3", "missing TFLite file identifier")
    return {"symbol": "g_model", "section": ".rodata", "file_offset": offset,
            "virtual_address": hex(start), "size": size,
            "observed_sha256": sha256(model_bytes)}


def check(data, document):
    firmware_claim, model_claim, reference = claims(document)
    observed_firmware = sha256(data)
    require(firmware_claim == observed_firmware, "firmware SHA-256 mismatch")
    model = locate_model(data)
    model.update(bom_ref=reference, claimed_sha256=model_claim)
    return {
        "status": "MATCH" if model_claim == model["observed_sha256"] else "MODEL_HASH_MISMATCH",
        "elf_sha256": observed_firmware,
        "model": model,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("ai_bom", type=Path)
    args = parser.parse_args()
    try:
        document = json.loads(args.ai_bom.read_text(encoding="utf-8"),
                              object_pairs_hook=unique_json_object)
        result = check(args.elf.read_bytes(), document)
    except (ELFError, OSError, ValueError, IndexError, RecursionError) as error:
        result = {"status": "UNVERIFIED", "reason": str(error)}
    print(json.dumps(result, indent=2))
    return {"MATCH": 0, "MODEL_HASH_MISMATCH": 1, "UNVERIFIED": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
