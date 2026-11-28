"""Regression tests for input rejection and evidence boundaries."""

import io
import shutil
import struct
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from fixtures import digest_entry, write_json
from verify import (CERT_SECTION, CONTROLLED_SECTIONS, FILES, MODEL_SECTION, RUNTIME_SECTION,
                    SIGNATURE_SECTION, elf_sections, read_bom, sha256, verify)


GOLDEN = Path(__file__).resolve().parent / "examples" / "clean"
ARM_BUNDLE = Path(__file__).resolve().parent / "zephyr_case" / "arm-bundle"


class ControlledReleaseTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(GOLDEN.is_dir(), "The bundled clean example is missing")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.bundle = Path(temporary.name)
        for filename in ["firmware.elf", *FILES.values()]:
            shutil.copyfile(GOLDEN / filename, self.bundle / filename)

    def test_invalid_schema_rejected(self):
        path = self.bundle / FILES["crypto"]
        document = read_bom(path)
        del document["components"][0]["name"]
        write_json(path, document)
        with self.assertRaisesRegex(ValueError, "fails CycloneDX schema"):
            verify(self.bundle)

    def test_bad_profile_asset_type_rejected(self):
        path = self.bundle / FILES["crypto"]
        document = read_bom(path)
        document["components"][0]["cryptoProperties"]["assetType"] = "algorithm"
        write_json(path, document)
        with self.assertRaisesRegex(ValueError, "assetType certificate"):
            verify(self.bundle)

    def test_duplicate_reference_rejected(self):
        path = self.bundle / FILES["software"]
        document = read_bom(path)
        document["components"].append({"type": "file", "name": "a second entry",
                                       "bom-ref": document["components"][0]["bom-ref"]})
        write_json(path, document)
        with self.assertRaisesRegex(ValueError, "duplicate bom-ref"):
            verify(self.bundle)

    def test_duplicate_json_key_rejected_before_schema_validation(self):
        path = self.bundle / FILES["model"]
        source = path.read_text(encoding="utf-8")
        component_start = source.index('"machine-learning-model"')
        key_start = source.index('"hashes": [', component_start)
        source = (source[:key_start]
                  + '"hashes": [{"alg": "SHA-256", "content": "' + 'f' * 64 + '"}],\n    '
                  + source[key_start:])
        path.write_text(source, encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            verify(self.bundle)

    def test_evidence_offsets_are_bounded_and_hash_valid(self):
        report = verify(self.bundle)
        self.assertEqual(report["status"], "verified")
        payload = (self.bundle / "firmware.elf").read_bytes()
        for check in report["checks"]:
            source = check["evidence"]
            if "offset" in source:
                start = source["offset"]
                end = start + source["length"]
                self.assertLessEqual(end, len(payload))
                self.assertEqual(sha256(payload[start:end]), source["sha256"])

    def test_invalid_elf_with_valid_bom_digests_is_unverifiable(self):
        payload = b"\x7fELF\x02\x01\x01"
        self.assertEqual(elf_sections(payload), {})
        (self.bundle / "firmware.elf").write_bytes(payload)
        for filename in FILES.values():
            path = self.bundle / filename
            document = read_bom(path)
            document["metadata"]["component"]["hashes"] = digest_entry(sha256(payload))
            write_json(path, document)
        self.assertEqual(verify(self.bundle)["status"], "unverifiable")

    def test_invalid_elf_header_version_cannot_supply_section_evidence(self):
        payload = bytearray((self.bundle / "firmware.elf").read_bytes())
        struct.pack_into("<I", payload, 20, 0)  # e_version, distinct from EI_VERSION
        self.assertEqual(elf_sections(payload, section_names=CONTROLLED_SECTIONS), {})

    def test_filtered_duplicate_section_names_cannot_verify_model(self):
        path = self.bundle / "firmware.elf"
        original = path.read_bytes()
        elf = ELFFile(io.BytesIO(original))
        model_name = elf.get_section_by_name(MODEL_SECTION)["sh_name"]
        for section_name in (".comment", ".bss"):
            with self.subTest(section=section_name):
                section_index = elf.get_section_index(section_name)
                header_offset = elf["e_shoff"] + section_index * elf["e_shentsize"]
                payload = bytearray(original)
                struct.pack_into("<I", payload, header_offset, model_name)
                path.write_bytes(payload)
                for filename in FILES.values():
                    document_path = self.bundle / filename
                    document = read_bom(document_path)
                    document["metadata"]["component"]["hashes"] = digest_entry(sha256(payload))
                    write_json(document_path, document)

                sections = elf_sections(payload)
                self.assertNotIn(MODEL_SECTION, sections)
                self.assertIn(RUNTIME_SECTION, sections)
                report = verify(self.bundle)
                checks = {check["rule"]: check for check in report["checks"]}
                self.assertEqual(report["status"], "unverifiable")
                self.assertEqual(checks["model.firmware_binding"]["status"], "verified")
                self.assertEqual(checks["model.digest"]["status"], "unverifiable")
                self.assertIsNone(checks["model.digest"]["evidence"])

    def test_controlled_names_ignore_overlapping_long_name_suffixes(self):
        path = self.bundle / "firmware.elf"
        original = path.read_bytes()
        elf = ELFFile(io.BytesIO(original))
        names = elf.get_section(elf["e_shstrndx"]).data()
        name_prefix = MODEL_SECTION.encode("ascii") + b".extra"
        long_name = name_prefix + b"x" * (128 * 1024) + b"\0"
        section_start = elf["e_shoff"]
        section_end = section_start + elf["e_shnum"] * elf["e_shentsize"]
        headers = bytearray(original[section_start:section_end])
        filtered_header = struct.Struct("<IIQQQQIIQQ")
        for suffix in range(256):
            headers.extend(filtered_header.pack(len(names) + suffix, 1, 0, 0, 0, 0, 0, 0, 0, 0))

        payload = bytearray(original)
        names_header = elf["e_shstrndx"] * elf["e_shentsize"]
        struct.pack_into("<QQ", headers, names_header + 24, len(payload), len(names) + len(long_name))
        payload.extend(names + long_name)
        struct.pack_into("<Q", payload, 40, len(payload))
        struct.pack_into("<H", payload, 60, len(headers) // elf["e_shentsize"])
        payload.extend(headers)

        expected = elf_sections(original, section_names=CONTROLLED_SECTIONS)
        self.assertEqual(set(expected), set(CONTROLLED_SECTIONS))
        self.assertEqual(elf_sections(payload, section_names=CONTROLLED_SECTIONS), expected)
        self.assertEqual(elf_sections(payload), {})
        path.write_bytes(payload)
        for filename in FILES.values():
            document_path = self.bundle / filename
            document = read_bom(document_path)
            document["metadata"]["component"]["hashes"] = digest_entry(sha256(payload))
            write_json(document_path, document)
        self.assertEqual(verify(self.bundle)["status"], "verified")

    def test_overlapping_load_segment_cannot_verify_model(self):
        path = self.bundle / "firmware.elf"
        payload = bytearray(path.read_bytes())
        model_offset = elf_sections(payload)[MODEL_SECTION][0]
        program_offset = struct.unpack_from("<Q", payload, 32)[0]
        program_size, program_count = struct.unpack_from("<HH", payload, 54)
        segments = []
        for index in range(program_count):
            header_offset = program_offset + index * program_size
            kind, _, file_offset, address, _, file_size, _, _ = struct.unpack_from(
                "<IIQQQQQQ", payload, header_offset)
            if kind == 1 and file_size:
                segments.append((header_offset, file_offset, address, file_size))
        anchor = next(item for item in segments
                      if item[1] <= model_offset < item[1] + item[3])
        shadow = next(item for item in segments if item != anchor)
        model_address = anchor[2] + model_offset - anchor[1]
        struct.pack_into("<Q", payload, shadow[0] + 16, model_address)
        path.write_bytes(payload)
        for filename in FILES.values():
            document_path = self.bundle / filename
            document = read_bom(document_path)
            document["metadata"]["component"]["hashes"] = digest_entry(sha256(payload))
            write_json(document_path, document)
        checks = {check["rule"]: check["status"] for check in verify(self.bundle)["checks"]}
        self.assertEqual(checks["model.digest"], "unverifiable")


@unittest.skipUnless(ARM_BUNDLE.is_dir(), "Build the adjacent Zephyr ARM bundle first")
class ZephyrBundleTests(unittest.TestCase):
    def test_real_arm_elf_and_four_asset_mutations(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary)
            for filename in ["firmware.elf", *FILES.values()]:
                shutil.copyfile(ARM_BUNDLE / filename, bundle / filename)
            self.assertEqual(verify(bundle)["status"], "verified")
            original = (bundle / "firmware.elf").read_bytes()
            sections = elf_sections(original)
            for name in (MODEL_SECTION, CERT_SECTION, SIGNATURE_SECTION, RUNTIME_SECTION):
                with self.subTest(section=name):
                    payload = bytearray(original)
                    payload[sections[name][0]] ^= 1
                    (bundle / "firmware.elf").write_bytes(payload)
                    for filename in FILES.values():
                        path = bundle / filename
                        document = read_bom(path)
                        document["metadata"]["component"]["hashes"] = digest_entry(sha256(payload))
                        write_json(path, document)
                    self.assertNotEqual(verify(bundle)["status"], "verified")


if __name__ == "__main__":
    unittest.main()
