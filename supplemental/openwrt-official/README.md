# OpenWrt 25.12.0 packaged CA evidence

This supplemental experiment checks one software claim and one certificate identity in the published OpenWrt 25.12.0 x86/64 generic root filesystem. It compares the OpenWrt target SBOM's `ca-bundle` version to the release manifest and the in-image APK package database. It then matches the ISRG Root X1 fingerprint published by the certificate operator to the DER bytes decoded from the CA bundle listed in that package record.

OpenWrt published the filesystem, SBOM and manifest. Their version agreement corroborates a publisher claim against the archive's package records. ISRG independently published the certificate fingerprint, which establishes the expected certificate identity for this check. The test locates those bytes in the OpenWrt archive. The ISRG fingerprint makes no claim about which firmware includes the certificate.

The release index provides the SHA-256 pins enforced by the checker. The target SBOM uses CycloneDX 1.4, records the upstream version without the package revision, and has no digest binding to the root filesystem. The target manifest and APK database both record the exact package version `20250419-r2`. No CBOM or AI-BOM was used. This adapter runs separately from the SafeIoT ELF verifier and assesses packaged evidence only. It does not assess the certificates an installed device trusts at runtime, establish device identity, or verify the entire package inventory. Results belong outside the controlled benchmark totals.

- [Official release index and SHA-256 values](https://downloads.openwrt.org/releases/25.12.0/targets/x86/64/)
- [ISRG Certificate Policy and Certification Practice Statement v6.1](https://letsencrypt.org/documents/isrg-cp-cps-v6.1/)
- [ISRG Root X1 reference PEM](https://letsencrypt.org/certs/isrgrootx1.pem)

## Replay with Python 3

Download these three publisher files into one directory:

- [Generic tar rootfs](https://downloads.openwrt.org/releases/25.12.0/targets/x86/64/openwrt-25.12.0-x86-64-generic-targz-rootfs.img.gz), saved as `rootfs.tar.gz`
- [Target CycloneDX SBOM](https://downloads.openwrt.org/releases/25.12.0/targets/x86/64/openwrt-25.12.0-x86-64.bom.cdx.json)
- [Target package manifest](https://downloads.openwrt.org/releases/25.12.0/targets/x86/64/openwrt-25.12.0-x86-64.manifest)

```text
python replay.py <inputs>
python replay.py <inputs> --control mismatch
python replay.py <inputs> --control missing
```

| Run | Software | Certificate | Exit |
| --- | --- | --- | --- |
| Publisher inputs and ISRG reference | Verified | Verified, one match among 150 PEM blocks at byte range [121121, 123059) of the CA bundle | 0 |
| Local version and digest mismatches | Contradicted | Contradicted | 1 |
| Local path override to a missing archive member | Verified | Unverifiable | 2 |

The two controls leave publisher inputs untouched. The mismatch control changes both compared claim values. The missing control requests an absent archive member while retaining the correct certificate fingerprint. The raw outcomes are in `positive.json`, `mismatch.json`, and `missing.json`. The reference PEM was independently downloaded and decoded with Windows CertUtil to corroborate the published fingerprint. Replay pins the authoritative fingerprint directly.
