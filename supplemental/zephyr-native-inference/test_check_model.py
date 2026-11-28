import copy
import io
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from check_model import RELEASE, check, locate_model, unique_json_object

HERE = Path(__file__).resolve().parent
CASE = RELEASE / "supplemental" / "zephyr-native-inference"
ELF = CASE / "zephyr-native.elf"
MATCH = HERE / "matching.aibom.cdx.json"
MISMATCH = HERE / "mismatch.aibom.cdx.json"


class ModelClaimTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ELF.read_bytes()
        cls.elf = ELFFile(io.BytesIO(cls.data))
        cls.claim = json.loads(MATCH.read_bytes())
        cls.model = cls.elf.get_section_by_name(".symtab").get_symbol_by_name("g_model")[0]
        vaddr = cls.model["st_value"]
        cls.load = next(index for index, segment in enumerate(cls.elf.iter_segments())
                        if segment["p_type"] == "PT_LOAD"
                        and segment["p_vaddr"] <= vaddr < segment["p_vaddr"] + segment["p_memsz"])
        cls.load_offset = cls.elf["e_phoff"] + cls.load * cls.elf["e_phentsize"]

    def changed_elf(self, offset, fmt, *values):
        data = bytearray(self.data)
        struct.pack_into(fmt, data, offset, *values)
        return data

    def test_matches_original_package_and_reports_precise_symbol_range(self):
        result = check(self.data, self.claim)
        evidence = json.loads((CASE / "evidence.json").read_bytes())
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["elf_sha256"], evidence["elf_sha256"])
        for actual, recorded in (("size", "model_bytes"), ("file_offset", "file_offset"),
                                 ("observed_sha256", "model_sha256"),
                                 ("virtual_address", "virtual_address")):
            self.assertEqual(result["model"][actual], evidence[recorded])

    def test_cli_exits_zero_for_match_and_one_for_negative_claim(self):
        for document, code, status in ((MATCH, 0, "MATCH"),
                                        (MISMATCH, 1, "MODEL_HASH_MISMATCH")):
            with self.subTest(document=document):
                result = subprocess.run([sys.executable, "-B", str(HERE / "check_model.py"),
                                         str(ELF), str(document)], capture_output=True, check=False)
                self.assertEqual(result.returncode, code, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], status)

    def test_negative_changes_only_model_digest(self):
        negative = json.loads(MISMATCH.read_bytes())
        negative["components"][0]["hashes"] = self.claim["components"][0]["hashes"]
        self.assertEqual(negative, self.claim)

    def test_recorded_evidence_reproduces(self):
        recorded = json.loads((CASE / "model-check-evidence.json").read_bytes())
        self.assertEqual(recorded["matching"],
                         {"exit_code": 0, "result": check(self.data, self.claim)})
        negative = json.loads(MISMATCH.read_bytes())
        self.assertEqual(recorded["mismatching"],
                         {"exit_code": 1, "result": check(self.data, negative)})

    def test_firmware_claim_must_match(self):
        claim = copy.deepcopy(self.claim)
        claim["metadata"]["component"]["hashes"][0]["content"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "firmware SHA-256 mismatch"):
            check(self.data, claim)

    def test_duplicate_model_hash_claim_rejected(self):
        claim = copy.deepcopy(self.claim)
        hashes = claim["components"][0]["hashes"]
        hashes.append(hashes[0])
        with self.assertRaisesRegex(ValueError, "exactly one SHA-256 claim"):
            check(self.data, claim)

    def test_duplicate_json_field_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON field"):
            json.loads('{"version": 1, "version": 2}', object_pairs_hook=unique_json_object)

    def test_model_spilling_into_zero_fill_rejected(self):
        segment = self.elf.get_segment(self.load)
        filesz = self.model["st_value"] - segment["p_vaddr"] + self.model["st_size"] - 1
        data = self.changed_elf(self.load_offset + 32, "<Q", filesz)
        with self.assertRaisesRegex(ValueError, "map all g_model bytes"):
            locate_model(data)

    def test_conflicting_zero_fill_load_rejected(self):
        extra = next(index for index, segment in enumerate(self.elf.iter_segments())
                     if segment["p_type"] == "PT_NOTE")
        extra_offset = self.elf["e_phoff"] + extra * self.elf["e_phentsize"]
        data = self.changed_elf(extra_offset, "<IIQQQQQQ",
                                1, 4, self.model["st_value"] % 4096, self.model["st_value"], 0, 0, 1, 1)
        with self.assertRaisesRegex(ValueError, "one overlapping PT_LOAD"):
            locate_model(data)

    def test_disagreement_between_section_and_segment_offset_rejected(self):
        shoff = self.elf["e_shoff"] + self.model["st_shndx"] * self.elf["e_shentsize"]
        sec = self.elf.get_section(self.model["st_shndx"])
        data = self.changed_elf(shoff + 24, "<Q", sec["sh_offset"] + 1)
        with self.assertRaisesRegex(ValueError, "declared offset"):
            locate_model(data)

    def test_duplicate_model_symbol_rejected(self):
        table = self.elf.get_section_by_name(".symtab")
        index = next(i for i, symbol in enumerate(table.iter_symbols())
                     if i > 0 and symbol.name != "g_model")
        offset = table["sh_offset"] + index * table["sh_entsize"]
        data = self.changed_elf(offset, "<I", self.model["st_name"])
        with self.assertRaisesRegex(ValueError, "one g_model symbol"):
            locate_model(data)


if __name__ == "__main__":
    unittest.main()
