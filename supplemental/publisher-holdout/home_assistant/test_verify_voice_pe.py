import hashlib
import struct
import unittest
from unittest.mock import patch

from verify_voice_pe import (
    Asset, MODEL_MANIFEST, app_segments, check_firmware_configuration,
    check_model_manifest, check_pin, evaluate, exact_membership,
)

DECLARATION = f"models:\n  - model: {MODEL_MANIFEST.url}\n    id: okay_nabu\n".encode()


def image_with_segments(*payloads, trailer=b""):
    header = bytes((0xE9, len(payloads))) + bytes(22)
    return header + b"".join(struct.pack("<II", 0x3C000000, len(part)) + part for part in payloads) + trailer


class VoicePeTests(unittest.TestCase):
    def test_exact_match_reports_offsets(self):
        result = exact_membership(image_with_segments(b"prefixMODELsuffix", b"misc"), b"MODEL")
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["segment_count"], 2)
        self.assertEqual(
            result["matches"],
            [{
                "segment_index": 0,
                "segment_load_address": 0x3C000000,
                "segment_start": 32,
                "segment_end_exclusive": 49,
                "model_start": 38,
                "model_end_exclusive": 43,
            }],
        )

    def test_model_in_trailer_is_not_application_evidence(self):
        result = exact_membership(image_with_segments(b"payload", trailer=b"MODEL"), b"MODEL")
        self.assertEqual(result["status"], "unverifiable")
        self.assertEqual(result["matches"], [])

    def test_absent_or_transformed_model_abstains(self):
        self.assertEqual(exact_membership(image_with_segments(b"MoDEL"), b"MODEL")["status"], "unverifiable")

    def test_model_cannot_cross_a_segment_boundary(self):
        first = b"prefix"
        second = b"suffix"
        cross_boundary = b"fix" + struct.pack("<II", 0x3C000000, len(second)) + b"suf"
        result = exact_membership(image_with_segments(first, second), cross_boundary)
        self.assertEqual(result["status"], "unverifiable")

    def test_truncated_later_segment_rejects_entire_image(self):
        image = image_with_segments(b"MODEL", b"next")
        with self.assertRaisesRegex(ValueError, "truncated.*payload"):
            exact_membership(image[:-1], b"MODEL")

    def test_invalid_esp_application_header_rejected(self):
        with self.assertRaisesRegex(ValueError, "application image header"):
            app_segments(b"x" * 24)

    def test_pin_requires_exact_payload(self):
        data = b"MODEL"
        asset = Asset("https://example.invalid", len(data), hashlib.sha256(data).hexdigest())
        check_pin(data, asset)
        with self.assertRaisesRegex(ValueError, "byte count"):
            check_pin(data[:-1], asset)
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            check_pin(b"OTHER", asset)

    def test_publisher_manifest_must_identify_the_model(self):
        check_model_manifest(b'{"type": "micro", "wake_word": "Okay Nabu", "model": "okay_nabu.tflite"}')
        with self.assertRaisesRegex(ValueError, "manifest"):
            check_model_manifest(b'{"type": "micro", "wake_word": "Okay Nabu", "model": "other.tflite"}')

    def test_firmware_configuration_must_declare_one_exact_reference(self):
        self.assertEqual(check_firmware_configuration(DECLARATION), 2)
        for config in (DECLARATION.replace(b".3/okay", b".4/okay"), DECLARATION * 2):
            with self.subTest(config=config), self.assertRaisesRegex(ValueError, "uniquely"):
                check_firmware_configuration(config)

    def test_missing_firmware_abstains_on_both_checks(self):
        with patch("verify_voice_pe.download", side_effect=OSError("missing firmware")):
            checks = evaluate()["checks"]
        self.assertEqual(checks["firmware_release_binding"]["status"], "unverifiable")
        self.assertEqual(checks["model_membership"]["status"], "unverifiable")

    def test_missing_model_does_not_discard_verified_firmware_binding(self):
        manifest = b'{"type": "micro", "wake_word": "Okay Nabu", "model": "okay_nabu.tflite"}'
        inputs = [b"firmware", DECLARATION, manifest, OSError("missing model")]
        with patch("verify_voice_pe.download", side_effect=inputs):
            checks = evaluate()["checks"]
        self.assertEqual(checks["firmware_release_binding"]["status"], "verified")
        self.assertEqual(checks["model_membership"]["status"], "unverifiable")


if __name__ == "__main__":
    unittest.main()
