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

## Same-release software, cryptographic implementation, and model evidence

`replay_release_evidence.py` checks three locally normalized claims for the same publisher archive and board. The reference values were obtained from publisher source and the ROMFS board manifest separately from the distributed binary. The checked-in [matching report](release-evidence.json) records hashes and byte ranges in the publisher's ELF, flash binary, and ROMFS.

| Claim | Reference | Observed device artifact evidence |
| --- | --- | --- |
| Mbed TLS version `3.6.2` | OpenMV pins MicroPython at `13d1192db30d69048a7ff4e7f54bd51650db4ad1`, which pins Mbed TLS at `107ea89daaefb9867ea9121002fbbdf926780e98`. The Mbed TLS build header names `3.6.2`. | The ELF symbol `mbedtls_version_obj` names a MicroPython string object whose pointer leads to `Mbed TLS 3.6.2`. The string and object bytes also match the distributed `firmware.bin`. |
| The function `mbedtls_sha256` provides SHA-256 | The pinned Mbed TLS SHA-256 implementation and header identify the entry point and its SHA-256 mode. MicroPython's common configuration enables SHA-256. | The ELF has one defined executable `mbedtls_sha256` symbol. The checker resolves its ARM Thumb address through a single file-backed load mapping and verifies that the 204-byte range is in `firmware.bin`. |
| Packaged FOMO model SHA-256 | The pinned ROMFS board manifest names the model, and the tagged model file supplies reference bytes. | The named model entry in `romfs0.img` has the same 57,040 bytes and SHA-256. |

[OpenMV source tree](https://api.github.com/repos/openmv/openmv/git/trees/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0?recursive=1) · [Pinned MicroPython source tree](https://api.github.com/repos/openmv/micropython/git/trees/13d1192db30d69048a7ff4e7f54bd51650db4ad1?recursive=1) · [String object constructor](https://github.com/openmv/micropython/blob/13d1192db30d69048a7ff4e7f54bd51650db4ad1/py/objstr.h#L32-L47) · [Version object](https://github.com/openmv/micropython/blob/13d1192db30d69048a7ff4e7f54bd51650db4ad1/extmod/modtls_mbedtls.c#L124) · [Mbed TLS version constants](https://github.com/Mbed-TLS/mbedtls/blob/107ea89daaefb9867ea9121002fbbdf926780e98/include/mbedtls/build_info.h) · [SHA-256 configuration](https://github.com/openmv/micropython/blob/13d1192db30d69048a7ff4e7f54bd51650db4ad1/extmod/mbedtls/mbedtls_config_common.h#L89-L90) · [SHA-256 mode contract](https://github.com/Mbed-TLS/mbedtls/blob/107ea89daaefb9867ea9121002fbbdf926780e98/include/mbedtls/sha256.h#L140-L170)

Run `python replay_release_evidence.py $inputs` after fetching the three files above and installing the verifier requirements. Add `--control software`, `--control crypto`, or `--control model` to substitute one false claim while keeping every publisher artifact byte intact. `--control missing-flash-evidence` withholds the flash bytes from the two ELF range checks. `python test_replay.py $inputs` compares the matching report and checks these outcomes.

| Replay | Software | Crypto | Model | Exit |
| --- | --- | --- | --- | ---: |
| Reference claims | Verified | Verified | Verified | 0 |
| Wrong Mbed TLS version | Contradicted | Verified | Verified | 1 |
| Wrong algorithm label for `mbedtls_sha256` | Verified | Contradicted | Verified | 1 |
| Wrong model digest | Verified | Verified | Contradicted | 1 |
| Withheld flash evidence | Unverifiable | Unverifiable | Verified | 3 |

The archive digest matches in all five runs, including all three stale-claim controls. The added checks exercise evidence relevant to the three BOM domains through a separate board-specific replay. The claims are local and the release supplies no three-BOM set to verify. ELF symbols corroborate compiled inclusion for the SHA-256 API. Execution, cryptographic behavior, full dependency and primitive inventories, signer identity, model-to-runtime linkage, and accuracy across other firmware lie outside this replay.

## Cross-release Mbed TLS version control

Two official OpenMV releases for the same OPENMV4P board declare different Mbed TLS versions in their tagged dependency source. Follow each OpenMV tree's MicroPython gitlink, then the MicroPython tree's `lib/mbedtls` gitlink to `include/mbedtls/build_info.h`. The v4.6.20 MicroPython path is `src/lib/micropython`. For v4.8.1 it is `lib/micropython`.

| Release | OpenMV tree | MicroPython tree | Mbed TLS header |
| --- | --- | --- | --- |
| [v4.6.20](https://github.com/openmv/openmv/releases/tag/v4.6.20) | [`3b1a367`](https://api.github.com/repos/openmv/openmv/git/trees/3b1a367b3e2045f4506ac894792c0124cbe7bf95?recursive=1) | [`827c2b8`](https://api.github.com/repos/openmv/micropython/git/trees/827c2b859fa723fde55a6bb2efc9df4d64da71de?recursive=1) | [`3.5.1` at `edb8fec`](https://github.com/Mbed-TLS/mbedtls/blob/edb8fec9882084344a314368ac7fd957a187519c/include/mbedtls/build_info.h#L27-L38) |
| [v4.8.1](https://github.com/openmv/openmv/releases/tag/v4.8.1) | [`2c24e0b`](https://api.github.com/repos/openmv/openmv/git/trees/2c24e0b7812cab1f22ed4fc0c68c67fcea6cecb0?recursive=1) | [`13d1192`](https://api.github.com/repos/openmv/micropython/git/trees/13d1192db30d69048a7ff4e7f54bd51650db4ad1?recursive=1) | [`3.6.2` at `107ea89`](https://github.com/Mbed-TLS/mbedtls/blob/107ea89daaefb9867ea9121002fbbdf926780e98/include/mbedtls/build_info.h#L27-L38) |

The test reads the version from each unmodified header and resolves each ELF's `mbedtls_version_obj` pointer. It checks the 16-byte object and 15-byte NUL-terminated version string against the corresponding `firmware.bin` ranges. Both matching pairings verify. Both cross-release pairings contradict under the same check.

| Source reference | v4.6.20 firmware | v4.8.1 firmware |
| --- | --- | --- |
| v4.6.20 header (3.5.1) | Verified | Contradicted |
| v4.8.1 header (3.6.2) | Contradicted | Verified |

From this directory, install the requirements, download the four inputs outside the checkout and run the offline regression. The two archives total approximately 150 MiB.

~~~powershell
$crossInputs = Join-Path ([System.IO.Path]::GetTempPath()) safeiot-openmv-cross-release
New-Item -ItemType Directory -Force $crossInputs | Out-Null
python -m pip install -r ../../requirements.txt
curl.exe -fLsS https://github.com/openmv/openmv/releases/download/v4.6.20/firmware_v4.6.20.zip -o "$crossInputs/openmv-v4.6.20.zip"
curl.exe -fLsS https://github.com/openmv/openmv/releases/download/v4.8.1/firmware_v4.8.1.zip -o "$crossInputs/openmv-v4.8.1.zip"
curl.exe -fLsS https://raw.githubusercontent.com/Mbed-TLS/mbedtls/edb8fec9882084344a314368ac7fd957a187519c/include/mbedtls/build_info.h -o "$crossInputs/v4.6.20-build_info.h"
curl.exe -fLsS https://raw.githubusercontent.com/Mbed-TLS/mbedtls/107ea89daaefb9867ea9121002fbbdf926780e98/include/mbedtls/build_info.h -o "$crossInputs/v4.8.1-build_info.h"
python test_cross_release_version.py $crossInputs
~~~

Exit 0 means the four expected outcomes and all source and firmware evidence fields match the [recorded output](cross-release-version-evidence.json). The test rejects inputs that differ from any of the four SHA-256 pins. The v4.6.20 archive pin was measured from the direct publisher download because the [release API](https://api.github.com/repos/openmv/openmv/releases/tags/v4.6.20) provides no asset digest. The v4.8.1 pin matches GitHub's listed digest.

This checks one embedded software-version claim. The v4.6.20 OPENMV4P archive has no ROMFS image for a comparable model-packaging check. A publisher three-BOM set, runtime verification, and independent signer evidence remain absent from this replay. The mixed OpenMV firmware licenses described above apply. Download the archives and headers directly from upstream and keep them outside submission artifacts.
