# OpenMV v4.8.1 release model check

OpenMV published v4.8.1 on 22 December 2025 at 07:47:06 UTC. The OPENMV4P ROMFS build manifest lists `{TOP}/lib/models/fomo_face_detection.tflite` as `tflite` with 16-byte alignment in ROMFS partition 0. The manifest is publisher-authored and pinned to release commit `2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0`. It has no model digest field. The SHA-256 reference comes from the separately fetched model bytes at the same commit.

- [Official release and archive digest](https://github.com/openmv/openmv/releases/tag/v4.8.1)
- [Board manifest](https://github.com/openmv/openmv/blob/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/boards/OPENMV4P/romfs.json)
- [Reference model](https://github.com/openmv/openmv/blob/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/lib/models/fomo_face_detection.tflite)
- [Publisher ROMFS encoder](https://github.com/openmv/openmv/blob/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/tools/mkromfs.py)
- [Publisher example using the ROMFS model](https://github.com/openmv/openmv/blob/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/scripts/examples/03-Machine-Learning/00-TensorFlow/tf_object_detection.py)

The archive's `OPENMV4P/romfs0.img` contains a named record for `fomo_face_detection.tflite`. At byte offset 7,872, its 57,040 data bytes match the pinned reference model exactly. The data starts at a 16-byte-aligned offset. The observed SHA-256 is `fc3aec94b4b02dc6819db3e2d63bfd8055c9757fb350008538d4c1604aea4cb4`. The separate `OPENMV4P/firmware.elf` is ARM ELF and contains zero exact contiguous copies of these model bytes; an alternate representation was not assessed. The matching comparison supports model packaging in the distributed ROMFS image. Runtime use, publisher signatures and CBOM coverage are outside this check.

Reproduce from this directory with Python 3.10 or later and curl. Keep the three downloads in a separate input directory outside the release checkout.

~~~powershell
$inputs = Join-Path ([System.IO.Path]::GetTempPath()) safeiot-openmv-inputs
New-Item -ItemType Directory -Force $inputs | Out-Null
curl.exe -fLsS https://github.com/openmv/openmv/releases/download/v4.8.1/firmware_v4.8.1.zip -o "$inputs/openmv-v4.8.1.zip"
curl.exe -fLsS https://raw.githubusercontent.com/openmv/openmv/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/boards/OPENMV4P/romfs.json -o "$inputs/romfs.json"
curl.exe -fLsS https://raw.githubusercontent.com/openmv/openmv/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/lib/models/fomo_face_detection.tflite -o "$inputs/fomo_face_detection.tflite"
python verify_openmv_romfs.py $inputs
python verify_openmv_romfs.py $inputs --claim-sha256 fc3aec94b4b02dc6819db3e2d63bfd8055c9757fb350008538d4c1604aea4cb5
~~~

The matching checker invocation returns exit 0 and the wrong-digest invocation returns exit 1. The second supplies a local one-digit digest control. Both preserve the publisher release and manifest bytes. The three pinned source hashes, ROMFS hash, and ARM ELF hash appear in `openmv-romfs-evidence.json`.

The exploratory `model-abstention-fixture-control.json` is from running the unchanged main verifier with the official ELF and the unmodified example's local fixture BOMs. It reports `model.digest` as `unverifiable` with no observed byte range. The overall contradiction and exit 1 come from the example BOMs' original synthetic firmware subject hashes. This is a fixture-swap control. The upstream declaration is a packaging manifest. No release-provided CycloneDX AI-BOM or CBOM was found.

To compare the positive, wrong-digest, and main-verifier reports against the committed records, install the release verifier's dependencies and run:

~~~powershell
python -m pip install -r ../../requirements.txt
python test_replay.py $inputs
~~~

Routine CI uses the bundled Zephyr ARM ELF for an offline report regression. The test renames the model section in a temporary copy to trigger the same fallback as the OpenMV fixture-swap control, then compares the full `model.digest` record with the stored OpenMV result. Run `python test_replay.py --offline-abstention` to repeat this check. The full publisher replay above also checks the firmware archive and ROMFS. It requires roughly 80 MiB of downloads, primarily the publisher archive.

OpenMV describes mixed terms across its firmware source. Most code is MIT-licensed, with GPL segments, other third-party terms, and proprietary non-commercial code. The individual model's license was not independently established. Fetch the archive and model directly from the publisher and keep those binaries out of submission artifacts. [OpenMV licensing notes](https://github.com/openmv/openmv/blob/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0/README.md#licensing)
