# Home Assistant Voice PE 26.9.0 publisher case

The [published 26.9.0 release](https://github.com/esphome/home-assistant-voice-pe/releases/tag/26.9.0) supplies the standard Home Assistant Voice PE ESP32-S3 OTA image. The [ESPHome distribution manifest](https://firmware.esphome.io/home-assistant-voice-pe/home-assistant-voice/manifest.json) listed the same SHA-256 when 26.9.0 was current. The script uses the versioned release asset and a frozen digest because that distribution manifest advances with releases.

The [tagged publisher configuration](https://github.com/esphome/home-assistant-voice-pe/blob/2644f4c794271d735d182ca7ebf899ed46164f4e/home-assistant-voice.yaml) declares Okay Nabu at model release 20241226.3. The model publisher separately provides a [JSON manifest and TFLite asset](https://github.com/kahrendt/microWakeWord/releases/tag/okay_nabu_20241226.3). These upstream documents supply the model-to-firmware association independently of this verifier. Neither the OTA image nor the model files are committed here. [Firmware source license](https://github.com/esphome/home-assistant-voice-pe/blob/2644f4c794271d735d182ca7ebf899ed46164f4e/LICENSE) · [Model source license](https://github.com/kahrendt/microWakeWord/blob/main/LICENSE)

The script checks the OTA image digest, the exact publisher configuration and its model declaration, and the separately published model manifest and file. It searches for exact contiguous model bytes within a single payload range defined by the [ESP32-S3 application image format](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/app_image_format.html). It excludes headers, padding outside segment payloads, and trailing material from model evidence. The JSON reports all matching file ranges with exclusive ends. Absent exact bytes or unavailable inputs give an unverifiable result. That result also covers transformed representations the check cannot interpret.

Run from this directory in the hosted workflow:

```text
python -m unittest discover -s . -p "test_*.py" -v
python verify_voice_pe.py
```

This covers one published firmware digest and one publisher-declared AI model byte identity. The model manifest supplies a narrow external label. This release does not provide the complete three-BOM comparison required for an independent full evaluation. This adapter does not infer SBOM or CBOM completeness, validate release signatures or hardware state, execute the model, or run the main verifier. The checks do not estimate accuracy on other firmware.
