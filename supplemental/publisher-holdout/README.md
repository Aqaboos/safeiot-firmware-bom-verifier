# Publisher release supplement

These two cases were collected after the paper and pitch. The sealed paper and submission source remain at [a0596d8](https://github.com/Aqaboos/safeiot-firmware-bom-verifier/tree/a0596d8e9f54750e6f307ab996e41b28e0f36ead). The pitch shows the author-designed benchmark and the Zephyr ARM artifact check. The cases below use separate scripts and add no observations to the paper's benchmark.

| Publisher release | Reference fixed independently of the tested binary | Observed artifact evidence | Coverage |
| --- | --- | --- | --- |
| [OpenMV v5.0.1, OPENMV4P](https://github.com/openmv/openmv/releases/tag/v5.0.1) | The tagged OpenMV tree pins [MicroPython](https://github.com/openmv/micropython/tree/dd984559aa42841908b78397b7dac32f57da803f), which pins [Mbed TLS 3.6.2](https://github.com/Mbed-TLS/mbedtls/blob/107ea89daaefb9867ea9121002fbbdf926780e98/include/mbedtls/build_info.h). The tagged [board manifest](https://github.com/openmv/openmv/blob/631681e5ac5ab332c920b6bf9cd3dba5cf299eac/boards/OPENMV4P/romfs_config.json) names `person_detect.tflite` with 16-byte alignment and the tagged source supplies its bytes. | The ELF version object yields 3.6.2, and the checked ranges match the release flash image. The 204-byte range for the SHA-256-capable API also matches the flash. The ROMFS model at offset 94,544 matches all 300,568 reference bytes. [Report](reports/openmv-v5.0.1.json) | Selected software, compiled crypto API inclusion, and AI model packaging claims on one release. No complete publisher-supplied BOM set. |
| [Home Assistant Voice PE 26.9.0](https://github.com/esphome/home-assistant-voice-pe/releases/tag/26.9.0) | The [tagged firmware YAML](https://github.com/esphome/home-assistant-voice-pe/blob/2644f4c794271d735d182ca7ebf899ed46164f4e/home-assistant-voice.yaml#L1729-L1730) declares the Okay Nabu model from a [separate model publisher](https://github.com/kahrendt/microWakeWord/releases/tag/okay_nabu_20241226.3). | The OTA image matches the pinned release digest. Exactly one 80,824-byte model match lies inside application segment 0 at byte offsets 370,464 through 451,287. [Report](reports/voice-pe-26.9.0.json) | Release-byte binding and one external AI model label. Software and cryptographic inventories were outside this case. |

The OpenMV software and crypto claims share the older release's Mbed TLS source lineage. The new release artifact and selected model extend the earlier check. The API supports SHA-256 and SHA-224 modes. The mapped bytes establish compiled inclusion. The replay did not measure which mode runs.

When the OpenMV replay withholds the flash image, the software and crypto checks return `unverifiable`. When it withholds ROMFS, the model check returns `unverifiable`. These are investigator-designed controls. The Voice PE unit tests use artificial byte ranges to test that a model in trailing data, across segments, absent, or transformed yields insufficient evidence.

Neither case runs the main three-BOM verifier, establishes inventory completeness, measures device execution or signer trust, or estimates field accuracy. Both are publisher artifact checks with narrow reference claims. Full independent three-BOM evaluation remains open.

## Reproduce

From the repository root on Linux with Python 3.11, run the commands below or use the [hosted workflow](../../.github/workflows/publisher-holdout.yml). The OpenMV run uses the existing supplemental ELF and ROMFS readers. The scripts download only pinned publisher inputs. The reports preserve hashes and byte ranges without redistributing the original firmware or models.

```sh
python -m pip install pyelftools==0.32
export PYTHONPATH=supplemental/openmv-official
python -B -m unittest discover -s supplemental/publisher-holdout -p test_openmv.py -v
python -B -m unittest discover -s supplemental/publisher-holdout/home_assistant -p 'test_*.py' -v
python -B supplemental/publisher-holdout/openmv_release.py --output /tmp/safeiot-openmv.json
python -B supplemental/publisher-holdout/home_assistant/verify_voice_pe.py > /tmp/safeiot-voice-pe.json
```

[OpenMV source licensing](https://github.com/openmv/openmv/blob/631681e5ac5ab332c920b6bf9cd3dba5cf299eac/README.md#licensing) · [Voice PE evidence and license details](home_assistant/README.md)
