"""Verify one publisher-declared model against a pinned ESPHome OTA image."""

import hashlib
import json
import struct
from dataclasses import asdict, dataclass
from http.client import HTTPException
from urllib.request import Request, urlopen


@dataclass(frozen=True)
class Asset:
    url: str
    size: int
    sha256: str


FIRMWARE_RELEASE = "26.9.0"
FIRMWARE_CONFIGURATION = (
    "https://github.com/esphome/home-assistant-voice-pe/blob/"
    "2644f4c794271d735d182ca7ebf899ed46164f4e/home-assistant-voice.yaml"
)
CONFIGURATION = Asset(
    "https://raw.githubusercontent.com/esphome/home-assistant-voice-pe/"
    "2644f4c794271d735d182ca7ebf899ed46164f4e/home-assistant-voice.yaml",
    71444,
    "e69845fd24011c37969ffd8c373a87babaead41d8785a12a85f51b6b672103c4",
)
FIRMWARE = Asset(
    "https://github.com/esphome/home-assistant-voice-pe/releases/download/"
    "26.9.0/home-assistant-voice-esp32s3.ota.bin",
    3250048,
    "557651452f49f335bc38e7dbed793547e535ee920b660fcbe860a2e3f1d1a842",
)
MODEL_MANIFEST = Asset(
    "https://github.com/kahrendt/microWakeWord/releases/download/"
    "okay_nabu_20241226.3/okay_nabu.json",
    416,
    "f8026e2ce93a0855ca23483036fd2d74ee924a2588d9ea6a6c6c7478fbf4be57",
)
MODEL = Asset(
    "https://github.com/kahrendt/microWakeWord/releases/download/"
    "okay_nabu_20241226.3/okay_nabu.tflite",
    80824,
    "d89128c4d16a72de429119fb2254ce46649553c2a24f5dd840175c80d7b9d094",
)
IMAGE_HEADER_BYTES = 24
SEGMENT_HEADER = struct.Struct("<II")
MAX_SEGMENTS = 16


def check_pin(data, asset):
    """Require the frozen byte count and SHA-256 before using any artifact."""
    if len(data) != asset.size:
        raise ValueError("byte count differs from publisher pin")
    if hashlib.sha256(data).hexdigest() != asset.sha256:
        raise ValueError("SHA-256 differs from publisher pin")


def download(asset):
    """Download the exact upstream asset with a bounded read."""
    with urlopen(Request(asset.url, headers={"User-Agent": "SafeIoT-evidence/1.0"}), timeout=30) as response:
        data = response.read(asset.size + 1)
    check_pin(data, asset)
    return data


def check_model_manifest(data):
    manifest = json.loads(data)
    if not isinstance(manifest, dict) or (
        manifest.get("type"), manifest.get("wake_word"), manifest.get("model")
    ) != ("micro", "Okay Nabu", "okay_nabu.tflite"):
        raise ValueError("publisher model manifest does not identify the pinned TFLite file")


def check_firmware_configuration(data):
    """Verify the explicit declaration in this exact, independently pinned YAML."""
    lines = data.splitlines()
    target = f"- model: {MODEL_MANIFEST.url}".encode("ascii")
    declared = [
        index for index, (model, identifier) in enumerate(zip(lines, lines[1:]), start=1)
        if model.strip() == target and identifier.strip() == b"id: okay_nabu"
    ]
    if len(declared) != 1:
        raise ValueError("publisher firmware configuration does not uniquely declare the pinned model")
    return declared[0]


def app_segments(image):
    """Return payload ranges from the documented ESP application image layout."""
    if len(image) < IMAGE_HEADER_BYTES or image[0] != 0xE9:
        raise ValueError("not a supported ESP application image header")
    count = image[1]
    if not 1 <= count <= MAX_SEGMENTS:
        raise ValueError("invalid ESP application segment count")

    segments = []
    cursor = IMAGE_HEADER_BYTES
    for index in range(count):
        if cursor + SEGMENT_HEADER.size > len(image):
            raise ValueError("truncated ESP application segment header")
        address, size = SEGMENT_HEADER.unpack_from(image, cursor)
        start = cursor + SEGMENT_HEADER.size
        end = start + size
        if end > len(image):
            raise ValueError("truncated ESP application segment payload")
        segments.append((index, address, start, end))
        cursor = end
    return segments


def exact_membership(image, model):
    """Check byte identity entirely inside one parsed application segment."""
    if not model:
        raise ValueError("model bytes are empty")
    segments = app_segments(image)
    matches = []
    for index, address, start, end in segments:
        offset = image.find(model, start, end)
        while offset != -1:
            matches.append(
                {
                    "segment_index": index,
                    "segment_load_address": address,
                    "segment_start": start,
                    "segment_end_exclusive": end,
                    "model_start": offset,
                    "model_end_exclusive": offset + len(model),
                }
            )
            offset = image.find(model, offset + 1, end)
    if not matches:
        return {
            "status": "unverifiable",
            "reason": "exact model bytes not found within one ESP application segment",
            "segment_count": len(segments),
            "matches": [],
        }
    return {"status": "verified", "segment_count": len(segments), "matches": matches}


def evaluate():
    assets = {"firmware": FIRMWARE, "firmware_yaml": CONFIGURATION,
              "model_manifest": MODEL_MANIFEST, "model": MODEL}
    report = {
        "publisher_firmware_release": FIRMWARE_RELEASE,
        "publisher_firmware_configuration": FIRMWARE_CONFIGURATION,
        "inputs": {name: asdict(asset) for name, asset in assets.items()},
        "checks": {
            "firmware_release_binding": {"status": "unverifiable"},
            "model_membership": {"status": "unverifiable"},
        },
    }
    checks = report["checks"]
    try:
        image = download(FIRMWARE)
    except (OSError, HTTPException, ValueError) as error:
        checks["firmware_release_binding"]["reason"] = str(error)
        checks["model_membership"]["reason"] = "pinned firmware unavailable"
        return report

    checks["firmware_release_binding"]["status"] = "verified"
    try:
        report["publisher_model_declaration_line"] = check_firmware_configuration(download(CONFIGURATION))
        check_model_manifest(download(MODEL_MANIFEST))
        model = download(MODEL)
        checks["model_membership"] = exact_membership(image, model)
    except (OSError, HTTPException, ValueError) as error:
        checks["model_membership"]["reason"] = str(error)
    return report


def main():
    report = evaluate()
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if all(check["status"] == "verified" for check in report["checks"].values()) else 2


if __name__ == "__main__":
    raise SystemExit(main())
