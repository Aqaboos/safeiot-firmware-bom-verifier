# Third-party materials

The three JSON schema files in the schemas directory come from the CycloneDX 1.7.1 release commit b29bae660048e0ad2fbc5f2972927b442ce951c4. Their Apache-2.0 license is in schemas/LICENSE. The verifier checks their published-copy digests before using them. [CycloneDX schemas](https://github.com/CycloneDX/specification/tree/b29bae660048e0ad2fbc5f2972927b442ce951c4/schema)

Fixture generation downloads the float and int8 sine-wave models from the TensorFlow Lite Micro project. The generator pins commit 8efacb0447638d7a29bae947526d27535a4bd1e2 and checks the individual SHA-256 values. Generated firmware and fixture input directories include the model bytes under TensorFlow Lite Micro’s Apache-2.0 license. Retain the upstream license and notices if redistributing those generated artifacts. [Pinned model source](https://github.com/tensorflow/tflite-micro/tree/8efacb0447638d7a29bae947526d27535a4bd1e2/tensorflow/lite/micro/examples/hello_world/models) · [TensorFlow Lite Micro license](https://github.com/tensorflow/tflite-micro/blob/8efacb0447638d7a29bae947526d27535a4bd1e2/LICENSE)

The two bundled example ELFs include those model bytes. The complete upstream Apache-2.0 text is included at third_party/TFLITE_MICRO_LICENSE.
The frozen case 14 and 20 ELFs under `examples/benchmark-replays` also include the pinned TensorFlow Lite Micro model bytes and synthetic test credentials.

## Zephyr nRF52840 ARM firmware

The [committed ARM ELF](zephyr_case/arm-bundle/firmware.elf) contains code from [Zephyr 4.3.0](https://github.com/zephyrproject-rtos/zephyr/tree/3568e1b6d5cdd51a6b964a2a1d6d29200fea2056) and the pinned TensorFlow Lite Micro float model. Their Apache-2.0 license texts are in [Zephyr's license](third_party/ZEPHYR_LICENSE) and [TensorFlow Lite Micro's license](third_party/TFLITE_MICRO_LICENSE). The certificate, signature, and runtime marker are synthetic test data.

The ELF also contains the following third-party material. The [firmware attribution file](third_party/zephyr-arm/NOTICE.txt) retains the source copyrights and Nordic binary redistribution terms. Include it and the linked license texts when redistributing this ELF.

- Nordic Semiconductor nrfx code under BSD-3-Clause and Arm system code under Apache-2.0 from the [pinned Nordic HAL](https://github.com/zephyrproject-rtos/hal_nordic/tree/7858281d843468fe53c829995fb63f45a227387a/nrfx). The Zephyr 4.3.0 manifest pins this revision.
- Arm CMSIS Core header code from the [pinned CMSIS revision](https://github.com/zephyrproject-rtos/CMSIS_6/tree/30a859f44ef8ab4dc8f84b03ed586fd16ccf9d74), as specified in the Zephyr 4.3.0 manifest. The [Apache-2.0 license](third_party/zephyr-arm/CMSIS_APACHE_2_0.txt) also accompanies the Arm system code from the Nordic HAL.
- GNU libgcc routines from the Ubuntu Arm GNU GCC 13.2.Rel1 toolchain, under GPL-3.0-or-later with GCC-exception-3.1. The [GPLv3 text](third_party/zephyr-arm/GCC_COPYING3.txt) and the [GCC Runtime Library Exception](third_party/zephyr-arm/GCC_COPYING_RUNTIME.txt) come from the [upstream GCC revision identified by Arm](https://github.com/gcc-mirror/gcc/tree/452a69cc676d7dbf7e9c9295ad1eb31ead69fa7b). The [Arm release notes](https://documentation-service.arm.com/static/666180bfd72aaf32efecd262) identify that upstream source revision.

## Supplemental artifacts

The [native simulator's provenance and licenses](supplemental/zephyr-native-inference/README.md#provenance-and-licenses) accompany its separate executable.

The supplemental ArduPilot trial links to upstream firmware and flash images and does not redistribute those binaries. Its scripts and locally authored declarations are under this repository's MIT license.

The supplemental AkiraOS and OpenMV trials likewise download publisher artifacts on demand; their firmware, SBOM, manifest, and model bytes are not included in this repository. See the respective trial READMEs for upstream licensing and provenance. The trial scripts are part of this repository's MIT-licensed source.

The [PX4 supplemental trial](supplemental/px4-official/README.md) also downloads publisher release assets on demand and does not redistribute the firmware packages or SPDX SBOM. Its own scripts are under this repository's MIT license. The [PX4 source](https://github.com/PX4/PX4-Autopilot/blob/v1.18.0/LICENSE) is BSD-3-Clause; the publisher's SPDX document declares CC0-1.0 for the document and Apache-2.0 for its NuttX package row. Those declarations do not grant a blanket license for every component in the firmware.

The [OpenWrt supplemental trial](supplemental/openwrt-official/README.md) links to upstream OpenWrt release files and the ISRG certificate reference. Those files are obtained separately for replay or optional reference checking. The replay script is under this repository's MIT license.
