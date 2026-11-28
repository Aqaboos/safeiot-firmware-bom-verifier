"""Extract the upstream g_model bytes and verify their ELF load mapping."""

import hashlib
import io
import json
import re
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def check(elf_path, model_source):
    elf_bytes = elf_path.read_bytes()
    elf = ELFFile(io.BytesIO(elf_bytes))
    symbols = elf.get_section_by_name(".symtab")
    model, = symbols.get_symbol_by_name("g_model")
    assert model["st_info"]["type"] == "STT_OBJECT"
    section = elf.get_section(model["st_shndx"])
    assert section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & 2
    address, size = model["st_value"], model["st_size"]
    delta = address - section["sh_addr"]
    offset = section["sh_offset"] + delta
    assert size > 0 and 0 <= delta <= section["sh_size"] - size
    matching, = [
        segment for segment in elf.iter_segments(type="PT_LOAD")
        if address < segment["p_vaddr"] + segment["p_memsz"]
        and segment["p_vaddr"] < address + size
    ]
    assert address - matching["p_vaddr"] == offset - matching["p_offset"]
    assert 0 <= offset - matching["p_offset"] <= matching["p_filesz"] - size
    model_bytes = elf_bytes[offset:offset + size]
    initializer = model_source.read_text(encoding="utf-8").split("g_model[] = {", 1)[1].split("};", 1)[0]
    upstream = bytes(int(value, 16) for value in re.findall(r"0x[0-9a-fA-F]{2}\b", initializer))
    assert model_bytes == upstream and model_bytes[4:8] == b"TFL3"
    assert symbols.get_symbol_by_name("_ZN6tflite16MicroInterpreter6InvokeEv")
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
    print(json.dumps(check(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
