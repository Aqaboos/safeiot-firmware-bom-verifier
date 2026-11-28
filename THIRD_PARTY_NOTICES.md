# Third-party materials

The three JSON schema files in the schemas directory come from the CycloneDX 1.7.1 release commit b29bae660048e0ad2fbc5f2972927b442ce951c4. Their Apache-2.0 license is in schemas/LICENSE. The verifier checks their published-copy digests before using them. [CycloneDX schemas](https://github.com/CycloneDX/specification/tree/b29bae660048e0ad2fbc5f2972927b442ce951c4/schema)

Fixture generation downloads the float and int8 sine-wave models from the TensorFlow Lite Micro project. The generator pins commit 8efacb0447638d7a29bae947526d27535a4bd1e2 and checks the individual SHA-256 values. Generated firmware and fixture input directories include the model bytes under TensorFlow Lite Micro’s Apache-2.0 license. Retain the upstream license and notices if redistributing those generated artifacts. [Pinned model source](https://github.com/tensorflow/tflite-micro/tree/8efacb0447638d7a29bae947526d27535a4bd1e2/tensorflow/lite/micro/examples/hello_world/models) · [TensorFlow Lite Micro license](https://github.com/tensorflow/tflite-micro/blob/8efacb0447638d7a29bae947526d27535a4bd1e2/LICENSE)

The two bundled example ELFs include those model bytes. The complete upstream Apache-2.0 text is included at third_party/TFLITE_MICRO_LICENSE.
The frozen case 14 and 20 ELFs under `examples/benchmark-replays` also include the pinned TensorFlow Lite Micro model bytes and synthetic test credentials.

The included ARM ELF in `zephyr_case/arm-bundle` is a local Zephyr 4.3.0 build of the accompanying example application. It contains Zephyr code and the pinned TensorFlow Lite Micro float model under their respective upstream licenses. The Zephyr Apache-2.0 license text is retained in `third_party/ZEPHYR_LICENSE`; the TensorFlow Lite Micro license text is retained above. The certificate, signature, and runtime marker are synthetic test data.

The supplemental ArduPilot trial links to upstream firmware and flash images and does not redistribute those binaries. Its scripts and locally authored declarations are under this repository's MIT license.
