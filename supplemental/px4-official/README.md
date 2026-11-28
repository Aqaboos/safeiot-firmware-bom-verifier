# PX4 NuttX revision in release firmware

The PX4 v1.18.0 release publishes the flashable FMU-v6X firmware package and an SPDX 2.3 SBOM for the same board target. SHA-256 for both downloads matched the publisher's GitHub release asset metadata. The earlier control package also matched its publisher digest. [v1.18.0 release](https://github.com/PX4/PX4-Autopilot/releases/tag/v1.18.0) · [v1.17.0 release](https://github.com/PX4/PX4-Autopilot/releases/tag/v1.17.0)

- [v1.18.0 firmware package](https://github.com/PX4/PX4-Autopilot/releases/download/v1.18.0/px4_fmu-v6x_default.px4), SHA-256 `5ceed73f42ec423e9b178e9518a0aa0b5553e7538b52cd6a217ce2bced788ea8`.
- [v1.18.0 SBOM](https://github.com/PX4/PX4-Autopilot/releases/download/v1.18.0/px4_fmu-v6x_default.sbom.spdx.json), SHA-256 `84af9270d4b5af46483a1e74ed69a25ff1bb9339c41332a879d318d5ba782722`.
- [v1.17.0 firmware package](https://github.com/PX4/PX4-Autopilot/releases/download/v1.17.0/px4_fmu-v6x_default.px4), SHA-256 `8f2c42787163b71e00758205ab0bed9df1669fd26d7a9f42d6f995cbabba0d7f`. For offline replay, save this one with a `-v1.17.0` suffix.

Base64 decoding and zlib decompression of the v1.18.0 package's `image` field produced 1,948,136 binary bytes with SHA-256 `423a19b4d0e3212aed69d12d3080f5cb7aee621ac6cd7042c70ec4096b51146f`. The SBOM's `NuttX` package gives `3cc0c49601597d4a0c4df43b134b0dbc633dd04c` as `versionInfo`. That exact NUL-terminated ASCII token appears once, at zero-based offset `0x186503` in the decompressed image. The NUL-terminated `v12.12.0` string starts at `0x1864fa`, and the `NuttShell (NSH) NuttX-12.12.0` banner starts at `0x189634`.

The PX4 SBOM generator reads the NuttX submodule pin from the parent Git tree and writes it to `versionInfo`. Separately, the firmware header generator reads the checked-out NuttX submodule's HEAD; `px4_os_version_string()` returns that value, and the `ver` command uses it as the OS Git hash. The tagged tree and SBOM therefore share source metadata by construction. The released binary provides the separate byte observation. [SBOM generator](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/Tools/ci/generate_sbom.py#L130-L149) · [Header generator](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/src/lib/version/px_update_git_header.py#L130-L145) · [Version function](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/src/lib/version/version.c#L318-L336) · [Version command](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/src/systemcmds/ver/ver.cpp#L239-L259) · [v1.18.0 Git tree](https://api.github.com/repos/PX4/PX4-Autopilot/git/trees/v1.18.0?recursive=1)

The older v1.17.0 image for the same board ID has its own tagged NuttX submodule revision `fb2fadf6f599c1406f052db013efd00a2518e72c` once at offset `0x18a70c`. Each release's revision is absent from the other release's image. [v1.17.0 Git tree](https://api.github.com/repos/PX4/PX4-Autopilot/git/trees/v1.17.0?recursive=1)

The result corroborates the SBOM's declared version of one component using bytes extracted independently from the firmware package. The SBOM, source, and firmware all come from PX4. Its SPDX firmware root declares `v1.18.0-dirty`, while the `.px4` wrapper's `git_identity` reports `v1.18.0`; the cause of that difference has not been established. Both the root and NuttX row set `filesAnalyzed` to `false`. The tagged source is contextual evidence, not proof of an exact clean-source build. The check does not independently rebuild the firmware or prove the identity of all linked NuttX code, the remaining SBOM entries, a CBOM, or an AI/ML-BOM.

The three original release assets are downloaded for replay and are not redistributed here. The PX4 repository and SPDX firmware root identify BSD-3-Clause, the published SPDX document declares a CC0-1.0 data license, and its NuttX row declares Apache-2.0 with other component licenses noted. Those terms are separate from the license on this supplement's own code. [PX4 license](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/LICENSE) · [published SPDX document](https://github.com/PX4/PX4-Autopilot/releases/download/v1.18.0/px4_fmu-v6x_default.sbom.spdx.json).

## Replay

Run from this directory with Python 3.10 or later. The tool downloads the three pinned publisher assets into memory, checks their SHA-256 values, and emits the result as JSON. The checked-in result is `verified-result.json`. The main SafeIoT verifier is unchanged by this supplement.

```sh
python -B verify_px4_nuttx.py
python -B test_replay.py
```

For offline replay, download the assets linked above to a directory of your choice. Keep the original filenames for v1.18.0. Name the v1.17.0 file `px4_fmu-v6x_default-v1.17.0.px4`. Pass `--assets /path/to/downloads` to either command. The three upstream assets are download-only and are excluded from this supplement.

The tests exercise modified and ambiguous inputs and compare a replay on the two real release images with the recorded JSON.
