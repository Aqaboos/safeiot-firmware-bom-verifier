import json
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ablation import SIGNATURE_INPUTS, component_verifier, packaged_signature
from verify import RUNTIME_REF, SIGNATURE_SECTION, SIGNER_REF, elf_sections, verify


CLEAN = Path(__file__).resolve().parent / "examples" / "clean"


class PackagedSignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.firmware = (CLEAN / "firmware.elf").read_bytes()
        cls.checks = [{"rule": rule, "status": "verified"} for rule in SIGNATURE_INPUTS]

    def test_verifies_packaged_signature(self):
        self.assertEqual(packaged_signature(self.firmware, self.checks), "verified")

    def test_detects_signature_byte_change(self):
        offset, _ = elf_sections(self.firmware)[SIGNATURE_SECTION]
        changed = bytearray(self.firmware)
        changed[offset] ^= 1
        self.assertEqual(packaged_signature(bytes(changed), self.checks), "contradicted")

    def test_abstains_without_bound_component_evidence(self):
        usable = [check for check in self.checks if check["rule"] != "model.firmware_binding"]
        self.assertEqual(packaged_signature(self.firmware, usable), "unverifiable")
        self.assertEqual(packaged_signature(b"", self.checks), "unverifiable")

    def test_wrong_references_do_not_affect_the_baseline(self):
        component_verify, _ = component_verifier()
        with TemporaryDirectory() as directory:
            bundle = Path(directory) / "bundle"
            shutil.copytree(CLEAN, bundle)
            declaration = bundle / "aibom.cdx.json"
            document = json.loads(declaration.read_text(encoding="utf-8"))
            for prop in document["components"][0]["properties"]:
                if prop["name"] in {RUNTIME_REF, SIGNER_REF}:
                    prop["value"] = "urn:wrong-reference"
            declaration.write_text(json.dumps(document), encoding="utf-8")
            contradicted = {check["rule"] for check in verify(bundle)["checks"]
                            if check["status"] == "contradicted"}
            self.assertEqual(contradicted, {"cross.model_runtime_metadata", "cross.model_signer"})
            report = component_verify(bundle)
            self.assertEqual(report["status"], "verified")
            self.assertEqual(packaged_signature(self.firmware, report["checks"]), "verified")


if __name__ == "__main__":
    unittest.main()
