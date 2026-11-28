# Supplemental ArduPilot firmware verification trial

The unmodified ArduCopter 4.7.3 CUAVv5-heli firmware was obtained from ArduPilot's [official versioned firmware directory](https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli/). The trial tests how the verifier handles firmware bindings and missing profile evidence on a separately sourced ARM board release. The test declarations were authored locally for this evaluation.

## Provenance

| Upstream file | Local SHA-256 |
| --- | --- |
| [ELF](https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli/arducopter-heli.elf) | `93e0dd91ab3d201c5763be556360dcc19e3ff1e73b174fcf2815c1b091805da2` |
| [APJ](https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli/arducopter-heli.apj) | `1c147e88c71052aa22d03423df0614dd919944ba1f532054299468fc0ea33fd8` |
| [Firmware version](https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli/firmware-version.txt) | `ecbdc476ebee5c2c63e3e650990358538ae060089139768d71b4e6830d7d6d3f` |
| [Git version](https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli/git-version.txt) | `91b0a201ad3e0a7de47fcd544cd2dabbe6a3cbf104e9e0ccbb7ae09e09b29b1f` |

Retrieved 29 November 2026 Riyadh time. The version file says 4.7.3 official and the Git sidecar gives `d9c5097c3d8333435712ffed86bca8ce00c4bb46`. The APJ records board ID 50 and Git identity `d9c5097c`. GNU readelf independently identifies the 2,962,036-byte ELF as a little-endian ARM executable. Decoding the 1,559,908-byte APJ image reproduced 1,559,896 file bytes from the ELF and 12 bytes of `ff` padding at two section gaps. The APJ comparison corroborates correspondence between the downloadable flash image and the ELF's loadable content. The hashes above were measured locally.

## Labels and outcomes

The matching and mismatched subject SHA-256 labels were established with PowerShell Get-FileHash before running the verifier. The five out-of-profile checks were labeled unverifiable based on GNU readelf section and symbol inspection and the supported profile documented by the verifier. The ELF has no dedicated SafeIoT metadata, certificate, model, or signature sections and no native `g_model` symbol. Each local declaration contains only firmware subject metadata and its digest. The release directory listing supplies firmware images and version metadata.

| Case | SBOM binding | CBOM binding | AI-BOM binding | Profile abstentions | Exit |
| --- | --- | --- | --- | --- | --- |
| Matching digests | verified | verified | verified | 5 | 3 |
| Wrong SBOM digest | contradicted | verified | verified | 5 | 1 |
| Wrong CBOM digest | verified | contradicted | verified | 5 | 1 |
| Wrong AI-BOM digest | verified | verified | contradicted | 5 | 1 |

The five abstentions on each case concern embedded runtime metadata, certificate fingerprint, model digest, model-to-runtime linkage, and model-to-signer linkage. The four cases matched all 32 rule-level labels and four expected exit codes. These are repeated checks of one firmware image. The local BOM controls and independent byte-level oracle establish behavior for subject digest checks on this image. A broader evaluation needs independently sourced and labeled component evidence that the verifier supports. External reviewer labeling, device execution, and upstream provenance signature validation were outside this trial.

## Reproduction

The package contains scripts and small reference metadata. Download the four official files linked above into this directory with their original filenames, or use this shell snippet from here.

```sh
base=https://firmware.ardupilot.org/Copter/stable-4.7.3/CUAVv5-heli
for file in arducopter-heli.elf arducopter-heli.apj firmware-version.txt git-version.txt; do
  curl -fSL --output "$file" "$base/$file" || exit 1
done
```

Use Python 3.10 or later and install the main verifier's requirements. Replace the example path with the path to your local verifier.

```sh
python -m pip install -r /path/to/safeiot/requirements.txt
python -B prepare.py
python -B compare.py /path/to/safeiot/verify.py
```

The preparation script checks all four SHA-256 pins, reproduces the APJ comparison, and builds the four local case bundles. The comparison script checks every rule status and exit code and saves the raw verifier output under each generated case. The original verifier script measured SHA-256 `b30ab6a829521d99313d8f8774fb1c7473d03792c4e096055be8fd4fde3817cc`. Expected rule outcomes are in `reference-labels.json`, and the APJ comparison is in `apj-check.json`. The firmware is read as data.
