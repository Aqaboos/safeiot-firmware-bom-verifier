# Firmware BOM Evidence Verifier

An offline command-line prototype checks three CycloneDX 1.7 declarations against a single firmware ELF. It reports verified, contradicted, or unverifiable for each supported check. Reports include the file offset, length and SHA-256 of available evidence.

## Evidence map

| Evidence | What it shows |
| --- | --- |
| [Controlled three-BOM benchmark](#controlled-benchmark) | The project authored the 25 cases and their expected labels. The full verifier found all 16 seeded contradictions, raised zero false alarms across nine non-contradiction cases, and abstained in five cases with insufficient evidence. |
| [Zephyr ARM fixture](zephyr_case/README.md) and [native simulator replay](docs/NATIVE_ZEPHYR.md) | The ARM bundle passed all eight offline artifact checks. In the separate simulator replay, the verifier confirmed the matching model digest and marked the bundle unverifiable because runtime, certificate, and signer evidence was missing. |
| [Publisher corroboration](supplemental/openmv-official/README.md#same-release-software-cryptographic-implementation-and-model-evidence) | Supplemental checks corroborate selected claims against publisher artifacts. The same-release OpenMV replay checks three locally authored claims. Withholding flash evidence makes the software version and crypto API checks unverifiable while the ROMFS model digest still verifies. |
| [Post-paper publisher supplement](supplemental/publisher-holdout/README.md) | A new OpenMV release corroborates selected software, compiled cryptography API, and model-packaging claims. Home Assistant Voice PE adds a separately published model label and a model-byte match in the OTA image. These are claim-level checks with partial coverage. |

The publisher trials cover individual claims. End-to-end verification of a publisher's three-BOM set and accuracy on deployed devices remain unmeasured.

## Quick start with bundled examples

The bundled examples need only Python 3.10 or later and the pinned Python dependencies. They are controlled synthetic releases, not commercial firmware.

~~~sh
python -m pip install -r requirements.txt
python verify.py examples/clean
python verify.py examples/mixed-release
~~~

The first command should exit 0 with eight verified checks. The second should exit 1 with three contradictions even though all three declarations name the same firmware SHA-256. It demonstrates a stale runtime version, certificate fingerprint, and model digest. See [example provenance and third-party terms](examples/README.md).
The captured output for the mixed example is [expected-report.json](examples/mixed-release/expected-report.json); rerun the command to compare the eight check results and their firmware byte ranges.

## Demo and benchmark

Run with Python 3.10 or later, GCC, GNU binutils, and OpenSSL on x86-64 Linux. On Windows, the build and binary tools run through the WSL distribution named Ubuntu. Model fixture generation downloads two pinned TensorFlow Lite Micro files. Verification uses bundled, digest-pinned schemas and runs offline. The verifier accepts little-endian ELF64 x86-64 and ELF32 ARM executables; it abstains when a claimed section's loaded memory range has ambiguous segment mappings.

~~~sh
python -m pip install -r requirements.txt
python fixtures.py .artifacts/demo
python verify.py .artifacts/demo
python benchmark.py .artifacts/benchmark
python ablation.py .artifacts/benchmark --output .artifacts/benchmark/ablation.json
python capture_replays.py --check
python -m unittest -v
python audit.py .artifacts/benchmark/golden .artifacts/benchmark/variant-int8
python verify.py .artifacts/benchmark/cases/24-other-build-declarations-rebound
~~~

A separate [Zephyr nRF52840 build](zephyr_case/README.md) provides an ARM firmware case with four named, loadable asset sections. Its exact validated [bundle](zephyr_case/arm-bundle) and [recorded report](zephyr_case/arm-bundle/expected-report.json) are included; run `python verify.py zephyr_case/arm-bundle` without rebuilding Zephyr. The bundle passed all eight checks, including the three firmware bindings, model digest, certificate fingerprint, runtime metadata, model-to-runtime link, and Ed25519 model-to-signer link. Its firmware SHA-256 was `2879eaf5d6aa5c7052a60956a367ed58dae5a6d1f4a7385fcbceabac54d8269e`. The ARM application reads these assets but has no inference engine; it has not been run on the board. The certificate and runtime identity are synthetic and provide no production trust assurance.

A [separately sourced Zephyr native simulator case](supplemental/zephyr-native-inference/README.md) runs the upstream TensorFlow Lite Micro Hello World application and records ten successful inference rows. Its model is a distinct 2,488-byte array in `.rodata`, and the supplemental evidence compares its file range against pinned upstream source. The [three-BOM native case](docs/NATIVE_ZEPHYR.md) checks the same model digest through the main verifier. A matching declaration verifies that one digest but leaves the bundle unverifiable because runtime, certificate, and signer evidence is absent; a wrong model hash is contradicted. This case is separate from the controlled benchmark and ARM checks, and it is not physical-board evidence.

A [supplemental trial on an official ArduPilot ELF](supplemental/ardupilot-official/README.md) exercises subject digest binding and abstention outside the generated fixtures. The ELF and flash image are downloaded from ArduPilot and checked against pinned hashes; only the small reproduction scripts and expected results are committed. Four locally authored declaration controls matched all 32 expected rule statuses, but the firmware lacks the profile evidence needed to judge component and linkage claims. This trial does not establish field accuracy for those checks.

A [supplemental OpenWrt 25.12.0 root filesystem replay](supplemental/openwrt-official/README.md) checks one SBOM package version against the installed package database and one packaged CA certificate against the fingerprint published independently by the certificate authority. Its standalone adapter reports a match, deliberate claim mismatches, and abstention on missing certificate evidence. This supplement is included in the current source archive but is not evaluated in the paper, pitch, or three-BOM benchmark.

Three supplemental [publisher-artifact trials](supplemental/akiraos-official/README.md) test narrower claims outside the synthetic benchmark. AkiraOS v1.7.1 supplies its own CycloneDX 1.4 SBOM and ARM firmware. A supplemental checker confirms that its declared Zephyr `v4.3.0` version agrees with the banner referenced by the ELF's named `boot_banner` function; a locally authored wrong-version control is contradicted, and a broken code pointer makes the result unverifiable. [OpenMV v4.8.1](supplemental/openmv-official/README.md) supplies a board ROMFS manifest naming a model, and the distributed ROMFS contains the named model bytes from the tagged source. A wrong local digest is contradicted. The checker found no exact contiguous copy of that model in the ELF, so the main verifier cannot verify its digest from that ELF alone. [PX4 v1.18.0](supplemental/px4-official/README.md) supplies an SPDX 2.3 SBOM and flashable firmware for the same board. The SBOM's NuttX revision matches one embedded version string, while the previous same-board release has a different revision. These are separate evidence rules, not successful end-to-end three-BOM runs. The publisher artifacts do not establish deployed-device contents or field accuracy.

A separate [same-release OpenMV replay](supplemental/openmv-official/README.md#same-release-software-cryptographic-implementation-and-model-evidence) checks the Mbed TLS version, compiled SHA-256 API and FOMO model digest against the publisher's firmware ELF, flash binary and ROMFS. The adapter verifies all three reference claims, detects three deliberate local claim mismatches, and abstains on both ELF claims when flash evidence is withheld. Publisher source provides the reference values. The current paper and source archive include this board-specific replay; the pitch shows the controlled benchmark and Zephyr ARM evidence. This replay provides no end-to-end evaluation on publisher BOMs. A [same-board cross-release version comparison](supplemental/openmv-official/README.md#cross-release-mbed-tls-version-control) verifies the two matching source/firmware pairs and contradicts both swapped pairs; it checks one version claim only.

The demo writes firmware.elf, provenance.json and three example BOM declarations to the output directory. The last command should exit with status 1 and report three artifact-level contradictions. The SHA-256 of the current firmware still matches all three file declarations in that example.

Verification exits with code 0 for verified, 1 for contradicted, 2 for invalid input or an operational error, and 3 for unverifiable. The [release pipeline gate](pipeline/README.md) wraps these outcomes in a JSON decision that CI can retain for every run. A [stage-layout harness](pipeline_harness/safeiot_bom_verifier/README.md) runs the gate from this checkout and includes a recorded blocked-release decision. The verifier reads regular files and never executes the ELF.

## Supported evidence

| Claim | Evidence and scope |
| --- | --- |
| Firmware binding | The SHA-256 in each BOM matches the supplied ELF. |
| Software metadata | The library name and version agree with metadata embedded in a loadable ELF section. |
| Cryptographic asset | The declared X.509 certificate fingerprint matches the certificate bytes extracted from the ELF. |
| Model digest | The declared hash matches the dedicated model section or the named native simulator model object. |
| Model to runtime metadata linkage | The AI-BOM reference resolves to the checked SBOM metadata for the same firmware. |
| Model to signer linkage | The AI-BOM reference resolves to the checked CBOM certificate, and the packaged Ed25519 signature verifies over the extracted model under the packaged public key. |

The verifier first rejects structurally invalid CycloneDX BOMs, duplicate JSON object keys, duplicate BOM references and cryptographic asset types outside its certificate profile. An omitted supported component is a discrepancy when its evidence is available. Missing claim fields or unobservable evidence can make a check inconclusive. It withholds a named ELF section when any other section header uses the same decoded name, including a header that would otherwise be filtered out. A rejected native `g_model` fallback records its abstention reason in the `model.digest` check. A section must agree with exactly one declared load interval. For x86-64, any other declared load interval touching the same 4 KiB pages also makes the evidence inconclusive. ARM uses byte-level intervals. These checks describe static ELF evidence. Actual process mappings require runtime evidence. Signer trust, certificate validity, model name, model behavior, runtime compatibility and actual runtime use lie outside the supported claims. The controlled benchmark's fixture runtime does not perform inference.

[Extension guide](docs/EXTENDING.md): adding a device or image format, a BOM parser, a rule, and labeled benchmark cases.

## Controlled benchmark

The benchmark compiles a freestanding x86-64 ELF with a float model, then evaluates 22 labeled cases. It compiles a separate int8 ELF with a different model, certificate, and embedded version, then adds a clean control and two cross-release mix-ups. Both builds use the same fixture design. The benchmark freezes expected changes separately from the verifier and compares the full observed rule set. A [recorded local run](results/benchmark-results.json) contains all 25 case outcomes and timings; a new run writes its own results to `.artifacts/benchmark/benchmark.json`. Timings vary by host and run.

| Method | Contradictions detected | False alarms | Inconclusive |
| --- | ---: | ---: | ---: |
| Firmware BOM Evidence Verifier | 16 / 16 | 0 | 5 |
| Component checks plus packaged Ed25519 signature | 14 / 16 | 0 | 4 |
| Component checks only, with both cross-BOM rules removed | 13 / 16 | 0 | 3 |
| Official schema validation only | 0 / 16 | 0 | 0 |
| Independent firmware SHA-256 comparison across BOM subjects | 4 / 16 | 0 | 1 |

The component-only ablation reruns the same 25 bundles with exactly the two cross-BOM rule blocks removed; the other six per-rule outputs are checked for equality. It misses the wrong runtime reference, wrong signer reference, and invalid packaged model signature cases, each of which it labels verified. A stronger artifact-aware baseline separately checks the packaged signature using the same ELF extractor and cryptography library, but ignores both cross-BOM references. It detects the bad signature and misses only the two wrong references. The [case-level result](results/ablation-results.json) records all 25 outcomes. The [exact case 14 and 20 bundles](examples/benchmark-replays) and their [raw reports](results/replays) are the frozen evidence replayed in the pitch. Run `capture_replays.py --check` to compare the recorded full and component-only reports byte for byte against these committed bundles. The fresh 25-case benchmark can vary in ELF layout and SHA-256 across compilers, so its report is checked by rule outcomes rather than against these frozen bytes. The recorded verifier source SHA-256 normalizes line endings to LF so Windows and Linux report the same source identity. The schema baseline accepts all 75 structurally valid documents in this semantic benchmark. These are controlled results, with no estimate of accuracy on unknown firmware. Two cross-release cases test the exact failure the demo illustrates.

The automated regression tests separately require rejection for a malformed BOM, duplicate JSON key, duplicate reference and out-of-profile crypto asset type. They check report byte ranges, require an unsupported ELF to yield an inconclusive result even when all three firmware digests agree, and reject evidence from overlapping load mappings. When the adjacent Zephyr bundle is present, the test also checks the ARM case and four one-byte asset mutations with the firmware hashes rebound. The audit extracts section bytes with GNU objcopy, compares them with build inputs, verifies signatures with OpenSSL, and checks the two synthetic runtime symbols in each linker map.

## Contest fit

The contribution is a small, reproducible profile that ties three kinds of BOM to the same release and reports the evidence for contradictions. CycloneDX defines the underlying inventory format, and tools such as Zephyr west spdx already generate build inventories. The prototype focuses on artifact comparison. Both the freestanding benchmark and the Zephyr-linked ARM build embed real TFLite model bytes and synthetic credentials. The test signers have publicly derivable keys. The publisher-artifact trials test software versions, model packaging, and certificate identity under supplemental rules. The controlled three-BOM results do not estimate performance on unknown devices.

The project addresses [SafeIoT Track 2](https://safe-iot.com/#hackathon): verification of software, cryptographic, and AI BOM claims against IoT firmware. It is a research prototype with controlled examples and explicit abstentions, not a general firmware inventory generator. See the [track requirements](https://docs.google.com/document/d/1XnCAlX3qjhVQM1xQTWx8th_L-iPoZyyqnb_N_99s_3Y/edit) for the competition context.

[CycloneDX specification](https://cyclonedx.org/specification/overview/) · [Zephyr TFLite Micro sample](https://github.com/zephyrproject-rtos/zephyr/tree/main/samples/modules/tflite-micro/hello_world) · [Zephyr SBOM documentation](https://docs.zephyrproject.org/latest/develop/west/zephyr-cmds.html)
