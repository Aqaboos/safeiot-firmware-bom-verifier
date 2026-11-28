# Zephyr TensorFlow Lite Micro inference case

The upstream Zephyr 4.3.0 Hello World sample ran ten sine-model predictions in the `native_sim/native/64` simulator. This case supplements the SafeIoT release bundle with a distinct model and an actual TensorFlow Lite Micro inference run. It uses Zephyr’s x86-64 Linux simulator and provides no physical-device evidence.

## Run the exact artifact

From this directory on x86-64 Linux with glibc 2.34 or later and the GNU C++ runtime installed:

```sh
sha256sum zephyr-native.elf
chmod +x zephyr-native.elf
./zephyr-native.elf -stop_at=0.10
```

The expected ELF SHA-256 is `0040fe56469f6a08faae2c8a1e5649a8e8f8af456ff55e66973c0a2816adca42`. The captured `runtime.log` contains the Zephyr boot banner, ten predictions, and the simulator’s stop message. One prediction is `x_value: 1.570796, y_value: 1.042060`. Upstream `main_functions.cpp` prints these values only after `MicroInterpreter::Invoke()` returns successfully.

## Verify the model bytes

The ELF’s `g_model` symbol identifies 2,488 bytes at file offset 70,280 in `.rodata`. `check_elf.py` confirms a unique file-backed `PT_LOAD` mapping for that range and compares the bytes with the upstream model initializer. `evidence.json` records the result and the model’s SHA-256, `b8ba5f16b2427f043058c4ee9d22558dc31a7f162a0e2f053712118088d524dc`.

In a negative check, flipping one bit with XOR `0x01` at zero-based file offset 70,344 in a copy of the ELF caused `check_elf.py` to reject the copy at the upstream byte comparison. To repeat the check, pass the changed copy and the same upstream `src/model.cpp` to `check_elf.py`.

The main SafeIoT verifier uses a dedicated `.safebom.model` section for the full cross-BOM checks. The upstream sample instead places its model within shared `.rodata`. The main verifier's [named-symbol fallback](../../docs/NATIVE_ZEPHYR.md) can check that model digest, while the overall bundle remains unverifiable without runtime, certificate, and signer evidence. This supplemental source check separately compares the symbol's bytes with pinned upstream source. The case has no release signer or SafeIoT descriptors.

An optional [single-claim AI-BOM adapter](MODEL_CHECK.md) compares a CycloneDX model declaration with the same unmodified executable. It accepts the matching declaration and rejects a one-character model hash change while the firmware bytes stay fixed. This is separate from the main three-BOM verifier and provides no signer or publisher assurance.

## Rebuild and rerun

Install Zephyr’s [Linux host dependencies](https://github.com/zephyrproject-rtos/zephyr/blob/3568e1b6d5cdd51a6b964a2a1d6d29200fea2056/doc/develop/getting_started/installation_linux.rst), including GCC, G++, CMake, Ninja, devicetree compiler, Git and Python. Initialize a west workspace with the Zephyr `v4.3.0` manifest. Create `.venv` at that workspace’s root with the `west` package and install `zephyr/scripts/requirements-base.txt` plus `pyelftools`. The build script fetches the pinned optional module itself.

```sh
export SAFEIOT_ZEPHYR_ROOT=/absolute/path/to/zephyr-workspace
bash build.sh
bash check.sh
```

The recorded build used Ubuntu 24.04, GCC 13.3.0, binutils 2.42, CMake 3.28.3 and West 1.5.0. The build scripts remap source paths and strip debug sections while preserving symbols. Rebuilds on other toolchains can produce a different ELF hash.

## Provenance and licenses

- [Zephyr v4.3.0](https://github.com/zephyrproject-rtos/zephyr/tree/3568e1b6d5cdd51a6b964a2a1d6d29200fea2056), commit `3568e1b6d5cdd51a6b964a2a1d6d29200fea2056`. Upstream source and license notices accompany the pinned tree. Its Apache 2.0 license text is included in `licenses/Zephyr.txt`.
- The [Hello World sample and model](https://github.com/zephyrproject-rtos/zephyr/tree/3568e1b6d5cdd51a6b964a2a1d6d29200fea2056/samples/modules/tflite-micro/hello_world) are from that Zephyr tree. The `src/model.cpp` array is copyright 2020 The TensorFlow Authors under Apache 2.0. Sample source headers also attribute contributions to The TensorFlow Authors and Aerlync Labs Inc.
- The [TensorFlow Lite Micro Zephyr module](https://github.com/zephyrproject-rtos/tflite-micro/tree/8d404de73acf7687831e16d88e86e4f73cfddf8e) is commit `8d404de73acf7687831e16d88e86e4f73cfddf8e`, as specified in [Zephyr’s optional manifest](https://github.com/zephyrproject-rtos/zephyr/blob/3568e1b6d5cdd51a6b964a2a1d6d29200fea2056/submanifests/optional.yaml). The module’s Apache 2.0 license and its exported FlatBuffers, gemmlowp, ruy and KissFFT license texts are included in `licenses/`.

The executable uses the host’s `libstdc++.so.6`, `libm.so.6` and `libc.so.6` dynamically. The package contains the Zephyr simulator executable and no copies of those host libraries.
