"""Regression checks against the three original publisher assets."""
import argparse
import json
import unittest
from pathlib import Path

from check_zephyr import STEM, check, evaluate, observe_banner


class ExternalZephyrTests(unittest.TestCase):
    assets = None

    def setUp(self):
        if self.assets is None:
            self.skipTest("Run this test script with the directory of original publisher assets")

    def test_publisher_claim(self):
        report = evaluate(self.assets)
        recorded = json.loads((Path(__file__).parent / "verified-result.json").read_text(encoding="utf-8"))
        self.assertEqual(report, recorded)
        self.assertEqual(report["publisher_claim"], {
            "json_pointer": "/components/1/version", "name": "zephyr", "version": "v4.3.0",
        })
        self.assertEqual(report["observed_firmware"]["version"], "v4.3.0")
        self.assertEqual(report["status"], "verified")

    def test_wrong_claim_control(self):
        report = evaluate(self.assets)
        self.assertEqual(report["evaluator_authored_wrong_version_control"], {
            "claimed_version": "v4.3.1", "status": "contradicted",
        })

    def test_tampered_pointer_abstains(self):
        firmware = (self.assets / f"{STEM}.elf").read_bytes()
        original = observe_banner(firmware)
        self.assertIsNotNone(original)
        literal_offset = int(original["boot_banner_literal_file_offset"], 16)
        changed = bytearray(firmware)
        changed[literal_offset] ^= 1
        observed = observe_banner(bytes(changed))
        self.assertIsNone(observed)
        self.assertEqual(check("v4.3.0", observed), "unverifiable")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("assets", type=Path)
    ExternalZephyrTests.assets = parser.parse_args().assets
    unittest.main(argv=[__file__], verbosity=2)
