"""Exercise the native model fallback through the main verifier."""

import io
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from elftools.elf.elffile import ELFFile

from native_model import PAGE_SIZE, locate_model
from native_zephyr_bundles import HERE, SOURCE, write_bundles
from verify import FILES, MODEL_SECTION, elf_sections, sha256, verify


class NativeBundleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.destination = Path(temporary.name)
        write_bundles(self.destination)
        self.bundle = self.destination / "matching"
        self.firmware = (self.bundle / "firmware.elf").read_bytes()

    def test_normal_cli_for_matching_and_mismatching_bundle(self):
        original = (SOURCE / "zephyr-native.elf").read_bytes()
        recorded = json.loads((SOURCE / "evidence.json").read_bytes())
        for variant, exit_code, overall, model_status in (
                ("matching", 3, "unverifiable", "verified"),
                ("mismatching", 1, "contradicted", "contradicted")):
            with self.subTest(variant=variant):
                bundle = self.destination / variant
                self.assertEqual((bundle / "firmware.elf").read_bytes(), original)
                process = subprocess.run(
                    [sys.executable, str(HERE / "verify.py"), str(bundle)],
                    capture_output=True, check=False,
                )
                self.assertEqual(process.returncode, exit_code, process.stderr)
                report = json.loads(process.stdout)
                recorded_report = HERE / "results" / f"native-zephyr-{variant}-report.json"
                self.assertEqual(report, json.loads(recorded_report.read_bytes()))
                self.assertEqual(report["status"], overall)
                self.assertEqual(report["firmware_sha256"], recorded["elf_sha256"])
                checks = {item["rule"]: item for item in report["checks"]}
                for kind in FILES:
                    self.assertEqual(checks[f"{kind}.firmware_binding"]["status"], "verified")
                for rule in ("software.embedded_runtime_metadata", "crypto.certificate_fingerprint",
                             "cross.model_runtime_metadata", "cross.model_signer"):
                    self.assertEqual(checks[rule]["status"], "unverifiable")
                model = checks["model.digest"]
                self.assertEqual(model["status"], model_status)
                self.assertEqual(model["evidence"], {
                    "file": "firmware.elf", "section": ".rodata", "symbol": "g_model",
                    "offset": recorded["file_offset"], "length": recorded["model_bytes"],
                    "sha256": recorded["model_sha256"],
                })

    def test_invalid_native_evidence_causes_abstention(self):
        elf = ELFFile(io.BytesIO(self.firmware))
        table = elf.get_section_by_name(".symtab")
        model = table.get_symbol_by_name("g_model")[0]
        address = model["st_value"]
        section = elf.get_section(model["st_shndx"])
        section_offset = elf["e_shoff"] + model["st_shndx"] * elf["e_shentsize"]
        load_index, load = next(
            (index, segment) for index, segment in enumerate(elf.iter_segments())
            if segment["p_type"] == "PT_LOAD"
            and segment["p_vaddr"] <= address < segment["p_vaddr"] + segment["p_memsz"]
        )
        note_index = next(index for index, segment in enumerate(elf.iter_segments())
                          if segment["p_type"] == "PT_NOTE")
        load_offset = elf["e_phoff"] + load_index * elf["e_phentsize"]
        note_offset = elf["e_phoff"] + note_index * elf["e_phentsize"]
        duplicate_index = next(index for index, symbol in enumerate(table.iter_symbols())
                               if index > 0 and symbol.name != "g_model")
        symbol_offset = table["sh_offset"] + duplicate_index * table["sh_entsize"]
        for reason, offset, layout, values in (
                ("PT_LOAD must map all g_model bytes at the declared offset", load_offset + 32, "<Q",
                 (address - load["p_vaddr"] + model["st_size"] - 1,)),
                ("g_model requires one overlapping PT_LOAD", note_offset, "<IIQQQQQQ",
                 (1, 4, (address + 1) % 4096, address + 1, 0, 0, 1, 1)),
                ("invalid PT_LOAD page congruence", load_offset, "<IIQQQQQQ",
                 (1, 4, load["p_offset"] + 1, load["p_vaddr"], load["p_paddr"],
                  load["p_filesz"], load["p_memsz"], 1)),
                ("PT_LOAD must map all g_model bytes at the declared offset", section_offset + 24, "<Q",
                 (section["sh_offset"] + 1,)),
                ("expected one g_model symbol", symbol_offset, "<I", (model["st_name"],))):
            with self.subTest(reason=reason, offset=offset):
                data = bytearray(self.firmware)
                struct.pack_into(layout, data, offset, *values)
                (self.bundle / "firmware.elf").write_bytes(data)
                for filename in FILES.values():
                    path = self.bundle / filename
                    document = json.loads(path.read_bytes())
                    document["metadata"]["component"]["hashes"][0]["content"] = sha256(data)
                    path.write_text(json.dumps(document), encoding="utf-8")
                process = subprocess.run(
                    [sys.executable, str(HERE / "verify.py"), str(self.bundle)],
                    capture_output=True, check=False,
                )
                self.assertEqual(process.returncode, 3, process.stderr)
                report = json.loads(process.stdout)
                checks = {check["rule"]: check for check in report["checks"]}
                self.assertEqual(report["status"], "unverifiable")
                self.assertEqual(checks["model.firmware_binding"]["status"], "verified")
                self.assertEqual(checks["model.digest"]["status"], "unverifiable")
                self.assertIsNone(checks["model.digest"]["evidence"])
                self.assertEqual(checks["model.digest"]["abstention_reason"], reason)

    def test_disjoint_load_ranges_sharing_model_page_abstain(self):
        for dedicated in (False, True):
            with self.subTest(dedicated=dedicated):
                self.check_disjoint_page_alias(dedicated)

    def check_disjoint_page_alias(self, dedicated):
        data = bytearray((HERE / "examples" / "clean" / "firmware.elf").read_bytes()
                         if dedicated else self.firmware)
        elf = ELFFile(io.BytesIO(data))
        if dedicated:
            section = elf.get_section_by_name(MODEL_SECTION)
            address, length = section["sh_addr"], section["sh_size"]
        else:
            model = elf.get_section_by_name(".symtab").get_symbol_by_name("g_model")[0]
            address, length = model["st_value"], model["st_size"]
        ph_offsets = [(elf["e_phoff"] + index * elf["e_phentsize"], segment)
                      for index, segment in enumerate(elf.iter_segments())]
        anchor, load = next((offset, segment) for offset, segment in ph_offsets
                            if segment["p_type"] == "PT_LOAD"
                            and segment["p_vaddr"] <= address < segment["p_vaddr"] + segment["p_filesz"])
        shadow = next(offset for offset, segment in ph_offsets if offset != anchor)
        end = address + length
        self.assertNotEqual(end % PAGE_SIZE, 0)
        shortened_size = end - load["p_vaddr"]
        struct.pack_into("<QQ", data, anchor + 32, shortened_size, shortened_size)
        struct.pack_into("<IIQQQQQQ", data, shadow, 0, 0, 0, 0, 0, 0, 0, 0)
        if dedicated:
            self.assertIn(MODEL_SECTION, elf_sections(data))
        else:
            self.assertEqual(locate_model(data)["size"], length)

        # New load starts at the first byte beyond the original load's declared interval.
        struct.pack_into("<IIQQQQQQ", data, shadow, 1, 4, end % PAGE_SIZE, end, 0, 0, 1, 1)
        if dedicated:
            self.assertNotIn(MODEL_SECTION, elf_sections(data))
        else:
            with self.assertRaisesRegex(ValueError, "one overlapping PT_LOAD"):
                locate_model(data)

    def test_malformed_metadata_cannot_supply_model_evidence(self):
        elf = ELFFile(io.BytesIO(self.firmware))
        table = elf.get_section_by_name(".symtab")
        strings = elf.get_section(table["sh_link"])
        names = elf.get_section(elf["e_shstrndx"])
        section_headers = elf["e_shoff"]
        names_header = section_headers + elf["e_shstrndx"] * 64
        for case, offset, layout, value in (
                ("EI_VERSION", 6, "<B", 0),
                ("e_version", 20, "<I", 0),
                ("wrong shstrtab type", names_header + 4, "<I", 1),
                ("shstrtab outside file", names_header + 24, "<Q", len(self.firmware)),
                ("out-of-range section name", section_headers, "<I", names["sh_size"]),
                ("unterminated shstrtab", names["sh_offset"] + names["sh_size"] - 1, "<B", 65),
                ("out-of-range symbol name", table["sh_offset"], "<I", strings["sh_size"]),
                ("unterminated strtab", strings["sh_offset"] + strings["sh_size"] - 1, "<B", 65)):
            with self.subTest(case=case):
                data = bytearray(self.firmware)
                struct.pack_into(layout, data, offset, value)
                with self.assertRaises(ValueError):
                    locate_model(data)

    def test_dedicated_section_takes_precedence(self):
        with patch("verify.locate_model") as fallback:
            report = verify(HERE / "examples" / "clean")
        fallback.assert_not_called()
        self.assertEqual(report["status"], "verified")


if __name__ == "__main__":
    unittest.main()
