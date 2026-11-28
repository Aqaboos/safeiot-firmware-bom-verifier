"""Corroborate an SPDX NuttX revision using a PX4 release image."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen
import zlib

TARGET = "px4_fmu-v6x_default"
BOARD_ID = 53
SBOM_REVISION = "3cc0c49601597d4a0c4df43b134b0dbc633dd04c"
OLDER_REVISION = "fb2fadf6f599c1406f052db013efd00a2518e72c"
SBOM_DIGEST = "84af9270d4b5af46483a1e74ed69a25ff1bb9339c41332a879d318d5ba782722"
FIRMWARE_DIGEST = "5ceed73f42ec423e9b178e9518a0aa0b5553e7538b52cd6a217ce2bced788ea8"
CONTROL_DIGEST = "8f2c42787163b71e00758205ab0bed9df1669fd26d7a9f42d6f995cbabba0d7f"
BASE_URL = "https://github.com/PX4/PX4-Autopilot/releases/download"
ASSETS = {
    "sbom": (f"{BASE_URL}/v1.18.0/{TARGET}.sbom.spdx.json", SBOM_DIGEST),
    "firmware": (f"{BASE_URL}/v1.18.0/{TARGET}.px4", FIRMWARE_DIGEST),
    "control": (f"{BASE_URL}/v1.17.0/{TARGET}.px4", CONTROL_DIGEST),
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def check_digest(data, expected):
    actual = sha256(data)
    if actual != expected:
        raise ValueError(f"SHA-256 mismatch: expected {expected}, got {actual}")
    return data


def decode_image(package_bytes):
    package = json.loads(package_bytes)
    payload = zlib.decompress(base64.b64decode(package["image"], validate=True))
    if package["board_id"] != BOARD_ID or len(payload) != package["image_size"]:
        raise ValueError("Unexpected board ID or decompressed image size")
    return payload


def read_spdx_revision(sbom):
    if sbom["spdxVersion"] != "SPDX-2.3":
        raise ValueError("Unexpected SPDX version")
    roots = [p for p in sbom["packages"] if p.get("primaryPackagePurpose") == "FIRMWARE"]
    if (len(roots) != 1 or roots[0]["name"] != TARGET
            or roots[0]["versionInfo"] != "v1.18.0-dirty"
            or roots[0]["filesAnalyzed"] is not False):
        raise ValueError("Unexpected SPDX firmware package or build label")
    nuttx = [p for p in sbom["packages"] if p["name"] == "NuttX"]
    if (len(nuttx) != 1 or nuttx[0]["versionInfo"] != SBOM_REVISION
            or nuttx[0]["filesAnalyzed"] is not False):
        raise ValueError("Unexpected SPDX NuttX revision")
    return nuttx[0]["versionInfo"]


def exact_token_offset(payload, token, expected):
    sequence = token.encode("ascii") + b"\0"
    offset = payload.find(sequence)
    if offset != expected or payload.count(sequence) != 1:
        raise ValueError(f"Expected exactly one {token!r} at offset {expected:#x}")
    return offset


def require_absent(payload, token):
    if token.encode("ascii") in payload:
        raise ValueError(f"Unexpected cross-release revision {token}")


def replay(directory=None):
    asset_bytes = {}
    for key, (url, expected) in ASSETS.items():
        if directory is None:
            with urlopen(url, timeout=30) as response:
                raw = response.read()
        else:
            name = url.rsplit("/", 1)[1]
            if key == "control":
                name = f"{TARGET}-v1.17.0.px4"
            raw = (directory / name).read_bytes()
        asset_bytes[key] = check_digest(raw, expected)

    sbom = json.loads(asset_bytes["sbom"])
    revision = read_spdx_revision(sbom)
    firmware_wrapper = json.loads(asset_bytes["firmware"])
    if firmware_wrapper["git_identity"] != "v1.18.0":
        raise ValueError("Unexpected firmware wrapper build label")
    payload = decode_image(asset_bytes["firmware"])
    control = decode_image(asset_bytes["control"])
    revision_offset = exact_token_offset(payload, revision, 0x186503)
    version_offset = exact_token_offset(payload, "v12.12.0", 0x1864FA)
    banner_offset = payload.find(b"NuttShell (NSH) NuttX-12.12.0")
    if banner_offset != 0x189634:
        raise ValueError("Unexpected NuttShell banner offset")
    control_offset = exact_token_offset(control, OLDER_REVISION, 0x18A70C)
    require_absent(control, revision)
    require_absent(payload, OLDER_REVISION)

    return {
        "publisher": "PX4",
        "scope": "One SPDX-declared NuttX revision corroborated by firmware metadata",
        "offset_basis": "zero-based bytes in the decompressed flash payload, hex",
        "status": "pass",
        "target": TARGET,
        "board_id": BOARD_ID,
        "assets": {name: {"url": url, "sha256": digest} for name, (url, digest) in ASSETS.items()},
        "positive": {
            "release": "v1.18.0",
            "spdx_version": sbom["spdxVersion"],
            "spdx_packages": len(sbom["packages"]),
            "spdx_firmware_version": "v1.18.0-dirty",
            "spdx_files_analyzed": False,
            "spdx_component": "NuttX",
            "spdx_revision": revision,
            "spdx_component_files_analyzed": False,
            "firmware_wrapper_git_identity": firmware_wrapper["git_identity"],
            "payload_bytes": len(payload),
            "payload_sha256": sha256(payload),
            "revision_offset": hex(revision_offset),
            "nuttx_version_string": "v12.12.0",
            "nuttx_version_offset": hex(version_offset),
            "nsh_banner_offset": hex(banner_offset),
            "older_revision_present": False,
        },
        "control": {
            "release": "v1.17.0",
            "tagged_nuttx_gitlink": OLDER_REVISION,
            "tagged_nuttx_gitlink_url": "https://api.github.com/repos/PX4/PX4-Autopilot/git/trees/v1.17.0?recursive=1",
            "payload_bytes": len(control),
            "payload_sha256": sha256(control),
            "revision_offset": hex(control_offset),
            "positive_revision_present": False,
        },
        "limits": [
            "The SPDX, firmware and source share a publisher.",
            "The runtime revision string does not prove full linked-code identity.",
            "No CBOM or AI-BOM was validated.",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--assets", type=Path, help="Read the pinned local downloads instead.")
    args = parser.parse_args()
    print(json.dumps(replay(args.assets), indent=2))


if __name__ == "__main__":
    main()
