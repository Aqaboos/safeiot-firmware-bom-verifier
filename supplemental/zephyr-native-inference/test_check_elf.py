import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CASE = Path(__file__).resolve().parent


class UpstreamModelCheckTest(unittest.TestCase):
    def test_model_byte_change_is_rejected_with_or_without_optimization(self):
        original = CASE / "zephyr-native.elf"
        evidence = json.loads((CASE / "evidence.json").read_bytes())
        data = bytearray(original.read_bytes())
        offset = evidence["file_offset"]
        model = data[offset:offset + evidence["model_bytes"]]

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "model.cpp"
            # Recreate the initializer locally so this regression test needs no Zephyr checkout.
            initializer = ", ".join(f"0x{byte:02x}" for byte in model)
            source.write_text(f"const unsigned char g_model[] = {{{initializer}}};\n", encoding="utf-8")
            modified = Path(directory) / "modified.elf"
            data[offset + 64] ^= 0x01
            modified.write_bytes(data)

            for options in (["-B"], ["-B", "-O"]):
                with self.subTest(options=options):
                    command = [sys.executable, *options, str(CASE / "check_elf.py")]
                    valid = subprocess.run([*command, str(original), str(source)],
                                           capture_output=True, text=True, check=False)
                    self.assertEqual(valid.returncode, 0, valid.stderr)
                    self.assertEqual(json.loads(valid.stdout), evidence)
                    invalid = subprocess.run([*command, str(modified), str(source)],
                                             capture_output=True, text=True, check=False)
                    self.assertEqual(invalid.returncode, 1)
                    self.assertEqual(invalid.stdout, "")
                    self.assertIn("g_model bytes do not match the upstream source array", invalid.stderr)
