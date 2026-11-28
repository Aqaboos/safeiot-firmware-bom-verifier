# ARM Zephyr case

This app links a pinned upstream TFLite Micro sine model, a self-signed test certificate, a model signature, and synthetic runtime metadata into named, file-backed flash sections of a Zephyr nRF52840 ELF. The startup code reads these assets. It does not run inference, has not been run on a board, and provides no production signer assurance.

## Rebuild

Use a Linux Zephyr 4.3.0 west workspace with the nRF52840 DK board support, CMake, Ninja, GNU binutils, an ARM toolchain, Python 3.10+, `west`, `pyelftools==0.33`, and the root `requirements.txt`. The validated local build used Zephyr commit `3568e1b6d5cdd51a6b964a2a1d6d29200fea2056`, Ubuntu 24.04 packages, CMake 3.28.3, ARM GCC 13.2.1, and ld 2.42. Its west dependencies were pinned by that Zephyr revision. The build is not claimed to be bit-for-bit reproducible across toolchains or paths.

Set `SAFEIOT_ZEPHYR_WORKSPACE` to the absolute directory containing `.west` and `zephyr`. The repository may be anywhere accessible from Linux. In a Python environment with the dependencies installed:

~~~sh
export SAFEIOT_ZEPHYR_WORKSPACE=/absolute/path/to/west-workspace
bash zephyr_case/build.sh
bash zephyr_case/check.sh
python verify.py zephyr_case/arm-bundle
~~~

The build script creates a fixture in the west workspace, copies the app and assets into its `app` directory, then builds for `nrf52840dk/nrf52840`. If an `arm-none-eabi-gcc` executable is on PATH, the script selects the cross-compile toolchain. Otherwise, configure the Zephyr SDK in your environment before running it. An optional workspace-local `.venv` is activated when present.

`check.sh` checks that ELF sections match the generated asset bytes and that four one-byte modifications are rejected. It then creates `zephyr_case/arm-bundle` for the main verifier. The committed reference bundle contains the exact ELF and three BOMs used in the pitch, its byte-range extraction evidence, and the expected verifier report. The local validated bundle passed eight checks and had firmware SHA-256 `2879eaf5d6aa5c7052a60956a367ed58dae5a6d1f4a7385fcbceabac54d8269e`. CI checks the committed report byte for byte. Another build can have a different ELF hash and should be evaluated on its own output.

The compiled ARM firmware carries [third-party notices and license terms](../THIRD_PARTY_NOTICES.md#zephyr-nrf52840-arm-firmware). Include them with redistributed copies of the ELF.

The public example bundles at `examples/` offer a much smaller first run and do not require a Zephyr toolchain.
