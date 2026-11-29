"""Compare two official OpenMV versions offline and assert the recorded evidence."""

import argparse
import io
import json
from pathlib import Path
import re
import zipfile

from elftools.elf.elffile import ELFFile

from replay_release_evidence import software_version
from verify_openmv_romfs import BOARD, sha256


RELEASES = {
    "v4.6.20": {
        "archive_sha256": "8f4a9d06c3e765510178a12fb432ff517db6a65ad726fafecc5e9a70bcf06d0c",
        "header_sha256": "1e565d615784289798e13a524b1bb34fc5c2af992612818ee476e14a4a7cd0a4",
    },
    "v4.8.1": {
        "archive_sha256": "02e415575caac4730ef6a47113267f1b7153fe0337845adf4cd8b4cfd0c9528d",
        "header_sha256": "71dcc5a8eb89cfed67796581c879c76da427549504067a4e529084a92a302ad1",
    },
}


def read_pinned(path, digest):
    data = path.read_bytes()
    if sha256(data) != digest:
        raise ValueError(f"SHA-256 mismatch for {path.name}")
    return data


def read_release(inputs, tag, pins):
    header = read_pinned(inputs / f"{tag}-build_info.h", pins["header_sha256"])
    versions = re.findall(
        rb'^#define MBEDTLS_VERSION_STRING[ \t]+"([0-9]+\.[0-9]+\.[0-9]+)"[ \t]*\r?$',
        header,
        re.MULTILINE,
    )
    if len(versions) != 1:
        raise ValueError(f"Expected one MBEDTLS_VERSION_STRING in {tag} header")
    archive = read_pinned(inputs / f"openmv-{tag}.zip", pins["archive_sha256"])
    with zipfile.ZipFile(io.BytesIO(archive)) as release:
        elf_bytes = release.read(f"{BOARD}/firmware.elf")
        flash = release.read(f"{BOARD}/firmware.bin")
    elf = ELFFile(io.BytesIO(elf_bytes))
    if elf["e_machine"] != "EM_ARM" or elf.elfclass != 32 or not elf.little_endian:
        raise ValueError(f"Expected little-endian ARM ELF32 for {tag}")
    observed, evidence = software_version(elf, flash)
    return {
        **pins,
        "firmware_elf_sha256": sha256(elf_bytes),
        "firmware_bin_sha256": sha256(flash),
        "reference_version": versions[0].decode("ascii"),
        "observed_version": observed,
        "version_evidence": evidence,
    }


def evaluate(inputs):
    releases = {tag: read_release(inputs, tag, pins) for tag, pins in RELEASES.items()}
    pairings = []
    for reference_tag, reference in releases.items():
        for firmware_tag, firmware in releases.items():
            claimed = reference["reference_version"]
            observed = firmware["observed_version"]
            pairings.append({
                "reference_release": reference_tag,
                "firmware_release": firmware_tag,
                "claimed": claimed,
                "observed": observed,
                "status": "verified" if observed == claimed else "contradicted",
            })
    return {"board": BOARD, "releases": releases, "pairings": pairings}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path, help="Directory with two archives and two headers")
    report = evaluate(parser.parse_args().inputs)
    expected = Path(__file__).with_name("cross-release-version-evidence.json")
    if report != json.loads(expected.read_text(encoding="utf-8")):
        raise ValueError(f"Output differs from {expected.name}")
    for pairing in report["pairings"]:
        reference = pairing["reference_release"]
        firmware = pairing["firmware_release"]
        print(f"{reference} source vs {firmware} firmware: {pairing['status']}")
    print("All four OpenMV version pairings matched recorded evidence.")


if __name__ == "__main__":
    main()
