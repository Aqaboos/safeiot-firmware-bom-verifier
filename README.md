# Firmware BOM Evidence Verifier

An offline command-line prototype checks three CycloneDX 1.7 declarations against a single firmware ELF. It reports verified, contradicted, or unverifiable for each supported check. Reports include the file offset, length and SHA-256 of available evidence.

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
python -m unittest -v
python audit.py .artifacts/benchmark/golden .artifacts/benchmark/variant-int8
python verify.py .artifacts/benchmark/cases/24-other-build-declarations-rebound
~~~

A separate [Zephyr nRF52840 build](zephyr_case/README.md) provides an ARM firmware case with four named, loadable asset sections. After building it, run `python verify.py zephyr_case/arm-bundle`. The validated local bundle passed all eight checks, including the three firmware bindings, model digest, certificate fingerprint, runtime metadata, model-to-runtime link, and Ed25519 model-to-signer link. Its firmware SHA-256 was `2879eaf5d6aa5c7052a60956a367ed58dae5a6d1f4a7385fcbceabac54d8269e`. The ARM application reads these assets but has no inference engine; it has not been run on the board. The certificate and runtime identity are synthetic and provide no production trust assurance.

The demo writes firmware.elf, provenance.json and three example BOM declarations to the output directory. The last command should exit with status 1 and report three artifact-level contradictions. The SHA-256 of the current firmware still matches all three file declarations in that example.

Verification exits with code 0 for verified, 1 for contradicted, 2 for invalid input or an operational error, and 3 for unverifiable. CI can archive the JSON and use the exit status as a gate. The verifier reads regular files and never executes the ELF.

## Supported evidence

| Claim | Evidence and scope |
| --- | --- |
| Firmware binding | The SHA-256 in each BOM matches the supplied ELF. |
| Software metadata | The library name and version agree with metadata embedded in a loadable ELF section. |
| Cryptographic asset | The declared X.509 certificate fingerprint matches the certificate bytes extracted from the ELF. |
| Model digest | The declared hash matches the bytes in the model section. |
| Model to runtime metadata linkage | The AI-BOM reference resolves to the checked SBOM metadata for the same firmware. |
| Model to signer linkage | The AI-BOM reference resolves to the checked CBOM certificate, and the packaged Ed25519 signature verifies over the extracted model under the packaged public key. |

The verifier first rejects structurally invalid CycloneDX BOMs, duplicate JSON object keys, duplicate BOM references and cryptographic asset types outside its certificate profile. An omitted supported component is a discrepancy when its evidence is available. Missing claim fields or unobservable evidence can make a check inconclusive. A section must be present in exactly one compatible loadable segment; overlapping mappings are inconclusive because the bytes at runtime could differ from the section's file bytes. Signer trust, certificate validity, model name, model behavior, runtime compatibility and actual runtime use lie outside the supported claims. The fixture runtime does not perform inference.

## Controlled benchmark

The benchmark compiles a freestanding x86-64 ELF with a float model, then evaluates 22 labeled cases. It compiles a separate int8 ELF with a different model, certificate, and embedded version, then adds a clean control and two cross-release mix-ups. Both builds use the same fixture design. The benchmark freezes expected changes separately from the verifier, compares the full observed rule set, and records timings and results in .artifacts/benchmark/benchmark.json.

| Method | Contradictions detected | False alarms | Inconclusive |
| --- | ---: | ---: | ---: |
| Firmware BOM Evidence Verifier | 16 / 16 | 0 | 5 |
| Official schema validation only | 0 / 16 | 0 | 0 |
| Independent firmware SHA-256 comparison across BOM subjects | 4 / 16 | 0 | 1 |

The schema baseline accepts all 75 structurally valid documents in this semantic benchmark. These are controlled results, with no estimate of accuracy on unknown firmware. Two cross-release cases test the exact failure the demo illustrates.

The automated regression tests separately require rejection for a malformed BOM, duplicate JSON key, duplicate reference and out-of-profile crypto asset type. They check report byte ranges, require an unsupported ELF to yield an inconclusive result even when all three firmware digests agree, and reject evidence from overlapping load mappings. When the adjacent Zephyr bundle is present, the test also checks the ARM case and four one-byte asset mutations with the firmware hashes rebound. The audit extracts section bytes with GNU objcopy, compares them with build inputs, verifies signatures with OpenSSL, and checks the two synthetic runtime symbols in each linker map.

## Contest fit

The contribution is a small, reproducible profile that ties three kinds of BOM to the same release and reports the evidence for contradictions. CycloneDX defines the underlying inventory format, and tools such as Zephyr west spdx already generate build inventories. The prototype focuses on artifact comparison. Both the freestanding benchmark and the Zephyr-linked ARM build embed real TFLite model bytes and synthetic credentials. The test signers have publicly derivable keys. Production or vendor firmware coverage remains an important contest gate.

Track 2 calls for a public permissively licensed GitHub repository, an ACM-format PDF with up to five main pages and up to two more for references and appendices, and a video up to five minutes using the official template. Entry is free and allows solo entrants or teams of up to four. The December 10, 2026, 11:59 p.m. AoE cutoff is December 11 at 2:59 p.m. in Riyadh. Awards of $2,500, $1,000 and $800 are across both tracks and subject to organizer checks. An organizer announcement warned that cash prizes may be restricted to U.S.-based participants; Saudi cash eligibility was not resolved as of 28 November 2026. [SafeIoT Hackathon](https://safe-iot.com/#hackathon) · [Track 2 rules](https://docs.google.com/document/d/1XnCAlX3qjhVQM1xQTWx8th_L-iPoZyyqnb_N_99s_3Y/edit) · [Pitch template](https://docs.google.com/presentation/d/1Spw4jJY4EMfca-S9v5YgR1F6E7alMJ3g0vhYLiVTcyE/) · [Organizer announcement](https://lists.spdx.org/g/spdx/topics?index=22079546)

[CycloneDX specification](https://cyclonedx.org/specification/overview/) · [Zephyr TFLite Micro sample](https://github.com/zephyrproject-rtos/zephyr/tree/main/samples/modules/tflite-micro/hello_world) · [Zephyr SBOM documentation](https://docs.zephyrproject.org/latest/develop/west/zephyr-cmds.html)
