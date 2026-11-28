# Analysis object

Each run takes a directory containing `firmware.elf`, `sbom.cdx.json`, `cbom.cdx.json`, and `aibom.cdx.json`. The three CycloneDX 1.7 files declare software, cryptographic, and AI claims about the ELF.

The checked-in [clean](../../examples/clean) and [mixed-release](../../examples/mixed-release) fixtures provide synthetic inputs. Pass either directory to the [harness](../../pipeline_harness/safeiot_bom_verifier/README.md) without rebuilding the firmware.
