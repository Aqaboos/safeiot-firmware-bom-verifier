import argparse
import base64
import json
from pathlib import Path
import unittest
import zlib

import verify_px4_nuttx as verifier


class ReplayTests(unittest.TestCase):
    def test_exact_token_checks_offset_and_uniqueness(self):
        token = verifier.SBOM_REVISION
        sequence = token.encode("ascii") + b"\0"
        self.assertEqual(verifier.exact_token_offset(b"xx" + sequence, token, 2), 2)
        for invalid in (sequence, b"xx" + sequence * 2, b"xx" + sequence[:-1]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verifier.exact_token_offset(invalid, token, 2)

    def test_cross_release_control_rejects_same_revision(self):
        token = verifier.OLDER_REVISION
        verifier.require_absent(verifier.SBOM_REVISION.encode("ascii"), token)
        with self.assertRaisesRegex(ValueError, "cross-release revision"):
            verifier.require_absent(token.encode("ascii"), token)

    def test_different_asset_rejected_before_decode(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            verifier.check_digest(b"wrong release asset", verifier.FIRMWARE_DIGEST)

    def test_wrong_board_or_size_rejected(self):
        package = {
            "board_id": verifier.BOARD_ID,
            "image": base64.b64encode(zlib.compress(b"sample")).decode("ascii"),
            "image_size": 6,
        }
        self.assertEqual(verifier.decode_image(json.dumps(package)), b"sample")
        for key in ("board_id", "image_size"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                verifier.decode_image(json.dumps({**package, key: 1}))

    def test_spdx_wrong_or_ambiguous_component_rejected(self):
        root = {"name": verifier.TARGET, "primaryPackagePurpose": "FIRMWARE",
                "versionInfo": "v1.18.0-dirty", "filesAnalyzed": False}
        nuttx = {"name": "NuttX", "versionInfo": verifier.SBOM_REVISION,
                 "filesAnalyzed": False}
        sbom = {"spdxVersion": "SPDX-2.3", "packages": [root, nuttx]}
        self.assertEqual(verifier.read_spdx_revision(sbom), verifier.SBOM_REVISION)
        for packages in ([root, nuttx, nuttx], [root, {**nuttx, "versionInfo": verifier.OLDER_REVISION}]):
            with self.subTest(packages=packages), self.assertRaises(ValueError):
                verifier.read_spdx_revision({**sbom, "packages": packages})
        with self.assertRaisesRegex(ValueError, "firmware package or build label"):
            verifier.read_spdx_revision({**sbom, "packages": [{**root, "versionInfo": "v1.18.0"}, nuttx]})


class PinnedAssetIntegrationTest(unittest.TestCase):
    assets = None

    def test_real_cross_release_replay_matches_record(self):
        expected = json.loads(Path(__file__).with_name("verified-result.json").read_text(encoding="utf-8-sig"))
        self.assertEqual(verifier.replay(self.assets), expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--assets", type=Path, help="Read local downloads. Otherwise download from PX4.")
    PinnedAssetIntegrationTest.assets = parser.parse_args().assets
    unittest.main(argv=[__file__])
