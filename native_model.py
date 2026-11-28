"""Locate the named model object in an x86-64 native simulator ELF."""

import hashlib
import io
import struct

from elftools.elf.elffile import ELFFile

MAX_ADDRESS = 1 << 64
PAGE_SIZE = 4096


def page_interval(address, size):
    return address // PAGE_SIZE, (address + size + PAGE_SIZE - 1) // PAGE_SIZE


def bounded_string_table(data, start, size):
    return (0 < size and 64 <= start <= len(data) - size
            and data[start] == 0 and data[start + size - 1] == 0)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def locate_model(data):
    require(len(data) >= 64 and data[:6] == b"\x7fELF\x02\x01",
            "expected x86-64 little-endian ET_EXEC")
    (_, elf_type, machine, version, _, programs, section_headers, _, header_size,
     ph_size, ph_count, sh_size, sh_count, names_index) = struct.unpack_from(
        "<16sHHIQQQIHHHHHH", data,
    )
    require(elf_type == 2 and machine == 62, "expected x86-64 little-endian ET_EXEC")
    require(data[6] == 1 and version == 1, "invalid ELF version")
    require(header_size == 64 and ph_size == 56 and sh_size == 64
            and 0 < ph_count < 0xffff and 0 < sh_count < 0xff00
            and 0 < names_index < sh_count, "unsupported ELF table layout")
    for offset, count, size in ((programs, ph_count, ph_size), (section_headers, sh_count, sh_size)):
        require(64 <= offset <= len(data) - count * size, "ELF table outside file")

    names_header = section_headers + names_index * sh_size
    names_type, names_flags = struct.unpack_from("<IQ", data, names_header + 4)
    names_start, names_size = struct.unpack_from("<QQ", data, names_header + 24)
    require(names_type == 3 and not names_flags & 0x800
            and bounded_string_table(data, names_start, names_size),
            "invalid section name string table")
    require(all(struct.unpack_from("<I", data, section_headers + index * sh_size)[0] < names_size
                for index in range(sh_count)), "section name outside string table")
    elf = ELFFile(io.BytesIO(data))
    sections = list(elf.iter_sections())
    require(sum(section.name == ".rodata" for section in sections) == 1,
            "expected one .rodata section")
    require(all(section.name != ".safebom.model" for section in sections),
            "dedicated model section takes precedence")
    tables = [section for section in sections if section["sh_type"] == "SHT_SYMTAB"]
    require(len(tables) == 1 and tables[0].name == ".symtab", "expected one static symbol table")
    table = tables[0]
    require(not table["sh_flags"] & 0x800 and table["sh_entsize"] == 24 and table["sh_size"] % 24 == 0
            and 64 <= table["sh_offset"] <= len(data) - table["sh_size"],
            "invalid static symbol table range")
    require(0 < table["sh_link"] < elf["e_shnum"], "invalid symbol string table index")
    strings = elf.get_section(table["sh_link"])
    require(strings is not None and strings["sh_type"] == "SHT_STRTAB"
            and not strings["sh_flags"] & 0x800
            and bounded_string_table(data, strings["sh_offset"], strings["sh_size"]),
            "invalid symbol string table range")
    require(all(struct.unpack_from("<I", data, offset)[0] < strings["sh_size"]
                for offset in range(table["sh_offset"],
                                    table["sh_offset"] + table["sh_size"], 24)),
            "symbol name outside string table")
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

    first_page, end_page = page_interval(start, size)
    overlaps = []
    for segment in elf.iter_segments(type="PT_LOAD"):
        base, memsz = segment["p_vaddr"], segment["p_memsz"]
        file_start, filesz = segment["p_offset"], segment["p_filesz"]
        require(filesz <= memsz and file_start + filesz <= len(data)
                and base + memsz <= MAX_ADDRESS, "invalid PT_LOAD bounds")
        alignment = segment["p_align"]
        require(alignment in (0, 1) or (alignment & (alignment - 1) == 0
                and base % alignment == file_start % alignment), "invalid PT_LOAD alignment")
        require(base % PAGE_SIZE == file_start % PAGE_SIZE, "invalid PT_LOAD page congruence")
        load_first, load_end = page_interval(base, memsz)
        if load_first < load_end and first_page < load_end and load_first < end_page:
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
            "observed_sha256": hashlib.sha256(model_bytes).hexdigest()}
