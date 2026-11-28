# AkiraOS v1.7.1 Nordic release evidence

AkiraOS released an ARM ELF and authored a CycloneDX 1.4 software BOM for the nRF54L15 development kit. Both original files match the pinned SHA-256 entries in the publisher's board-specific checksum list. The same release publisher supplied the package and the claim. It is external to the SafeIoT authors. The public checksum list is co-published and unsigned.

- [Release](https://github.com/ArturR0k3r/AkiraOS/releases/tag/v1.7.1)
- [ELF](https://github.com/ArturR0k3r/AkiraOS/releases/download/v1.7.1/akiraos-v1.7.1-nrf54l15dk.elf)
- [CycloneDX SBOM](https://github.com/ArturR0k3r/AkiraOS/releases/download/v1.7.1/akiraos-v1.7.1-nrf54l15dk.sbom.cdx.json)
- [SHA-256 checksums](https://github.com/ArturR0k3r/AkiraOS/releases/download/v1.7.1/SHA256SUMS-nrf54l15dk.txt)
- [AkiraOS Apache 2.0 project license](https://github.com/ArturR0k3r/AkiraOS/blob/v1.7.1/LICENSE)
- [Publisher release workflow](https://github.com/ArturR0k3r/AkiraOS/blob/v1.7.1/.github/workflows/release.yml)
- [Publisher SBOM generator](https://github.com/ArturR0k3r/AkiraOS/blob/v1.7.1/scripts/west_commands/akira.py)
- [Upstream Zephyr boot banner code](https://github.com/zephyrproject-rtos/zephyr/blob/v4.3.0/kernel/banner.c)

Run from the SafeIoT repository root. The release assets are downloaded on demand and are not included in this repository.

```sh
python -m pip install -r requirements.txt
mkdir -p .artifacts/akiraos-official
base=https://github.com/ArturR0k3r/AkiraOS/releases/download/v1.7.1
for asset in akiraos-v1.7.1-nrf54l15dk.elf akiraos-v1.7.1-nrf54l15dk.sbom.cdx.json SHA256SUMS-nrf54l15dk.txt; do
    curl --fail --location --silent --show-error "$base/$asset" -o ".artifacts/akiraos-official/$asset" || exit 1
done
python supplemental/akiraos-official/check_zephyr.py .artifacts/akiraos-official
python supplemental/akiraos-official/test_check_zephyr.py .artifacts/akiraos-official
```

The original publisher claim is `zephyr` version `v4.3.0` at `/components/1/version`. The released ARM ELF's named `boot_banner` function references a banner reporting `v4.3.0`. That ARM Thumb function loads its statically referenced banner into register r0 and branches to the named `printk` function. The checked string is in allocated, file-backed `rodata`. The evaluator-authored `v4.3.1` wrong-version control is contradicted using the same unchanged firmware evidence. The check does not trace a startup call path or execute the firmware.

The checked-in [recorded JSON result](verified-result.json) includes the publisher asset hashes and the observed byte offsets. The test suite compares a fresh run with that record.

The tests also modify the banner pointer in memory while leaving the correct banner bytes in the ELF. The evidence rule abstains because the firmware code no longer points to that banner. Running the main supplemental entry point on any modified asset fails the initial checksum check.

The checker exits 0 for a verified publisher claim and 1 for either contradiction or abstention; its JSON `status` field distinguishes the latter two outcomes. The executable mapping check and opcode decoding are specific to this pinned ARM release.

This single comparison establishes agreement between the published Zephyr version label and version metadata used by boot code. The executable implementation's exact upstream revision and all other BOM claims are outside the result. The SBOM generator inventories the west workspace, so a TFLM library entry supplies no ground truth for the presence of a model or linked TFLM code. The WAMR API returns 2.4.3 and AkiraOS embeds a 12-character prefix of the listed WAMR revision. The full revision is unresolved. The original AkiraOS release does not supply a CBOM or AI-BOM. The stock SafeIoT verifier rejects the vendor's CycloneDX 1.4 input. The separate checker uses SafeIoT's file-backed ELF validation and a narrow native ARM Thumb evidence rule.
