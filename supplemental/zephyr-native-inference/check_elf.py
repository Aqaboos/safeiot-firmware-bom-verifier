"""Extract the upstream g_model bytes and verify their ELF load mapping."""

import hashlib
import io
import json
import re
import sys
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile


def check(elf_path, model_source):
    elf_bytes = elf_path.read_bytes()
    elf = ELFFile(io.BytesIO(elf_bytes))
    symbols = elf.get_section_by_name(".symtab")
    models = symbols.get_symbol_by_name("g_model") if symbols is not None else None
    if not models or len(models) != 1:
        raise ValueError("expected exactly one g_model symbol")
    model = models[0]
    section_index = model["st_shndx"]
    if model["st_info"]["type"] != "STT_OBJECT" or not isinstance(section_index, int):
        raise ValueError("g_model must be a defined object")
    section = elf.get_section(section_index)
    if section["sh_type"] != "SHT_PROGBITS" or not section["sh_flags"] & 2:
        raise ValueError("g_model must be in an allocated file-backed section")
    address, size = model["st_value"], model["st_size"]
    delta = address - section["sh_addr"]
    offset = section["sh_offset"] + delta
    if size <= 0 or not 0 <= delta <= section["sh_size"] - size or offset + size > len(elf_bytes):
        raise ValueError("g_model range is outside its file-backed section")
    matching = [
        segment for segment in elf.iter_segments(type="PT_LOAD")
        if address < segment["p_vaddr"] + segment["p_memsz"]
        and segment["p_vaddr"] < address + size
    ]
    if len(matching) != 1:
        raise ValueError("expected exactly one PT_LOAD overlapping g_model")
    segment = matching[0]
    load_offset = offset - segment["p_offset"]
    if address - segment["p_vaddr"] != load_offset:
        raise ValueError("section and PT_LOAD disagree on the g_model file offset")
    if not 0 <= load_offset <= segment["p_filesz"] - size:
        raise ValueError("PT_LOAD does not back the entire g_model range with file bytes")
    model_bytes = elf_bytes[offset:offset + size]
    _, opening, body = model_source.read_text(encoding="utf-8").partition("g_model[] = {")
    initializer, closing, _ = body.partition("};")
    if not opening or not closing:
        raise ValueError("upstream source does not contain a complete g_model initializer")
    upstream = bytes(int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]{2}\b", initializer))
    if model_bytes != upstream:
        raise ValueError("g_model bytes do not match the upstream source array")
    if model_bytes[4:8] != b"TFL3":
        raise ValueError("missing TFLite file identifier")
    if not symbols.get_symbol_by_name("_ZN6tflite16MicroInterpreter6InvokeEv"):
        raise ValueError("missing MicroInterpreter::Invoke symbol")
    return {
        "elf_sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "architecture": elf["e_machine"],
        "elf_type": elf["e_type"],
        "model_symbol": model.name,
        "containing_section": section.name,
        "whole_section": delta == 0 and size == section["sh_size"],
        "file_offset": offset,
        "virtual_address": hex(address),
        "model_bytes": size,
        "model_sha256": hashlib.sha256(model_bytes).hexdigest(),
        "matches_upstream_source_array": True,
        "unique_file_backed_load_mapping": True,
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: check_elf.py ELF MODEL_SOURCE")
    try:
        evidence = check(Path(sys.argv[1]), Path(sys.argv[2]))
    except (ELFError, OSError, ValueError) as error:
        sys.exit(str(error))
    print(json.dumps(evidence, indent=2))
