"""Replay source-labeled evidence on an unchanged publisher OpenMV v5.0.1 archive."""

import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
from urllib.request import urlopen
from zipfile import ZipFile

from elftools.elf.elffile import ELFFile

from replay_release_evidence import compare, crypto_capability, software_version
from verify_openmv_romfs import extract_romfs

BOARD = 'OPENMV4P'
MODEL = 'person_detect.tflite'
OPENMV = '631681e5ac5ab332c920b6bf9cd3dba5cf299eac'
MICROPYTHON = 'dd984559aa42841908b78397b7dac32f57da803f'
MBEDTLS = '107ea89daaefb9867ea9121002fbbdf926780e98'
RAW = 'https://raw.githubusercontent.com/'
ARCHIVE_URL = 'https://github.com/openmv/openmv/releases/download/v5.0.1/firmware_v5.0.1.zip'
ARCHIVE_SHA256 = '1338b9607b57d88cf1de5aee115ea0e18cb17d06ff4d8dc55d6c022dba66dbc8'
ARCHIVE_LENGTH = 90_999_894
REF_URLS = {
    'manifest': f'{RAW}openmv/openmv/{OPENMV}/boards/{BOARD}/romfs_config.json',
    'model': f'{RAW}openmv/openmv/{OPENMV}/lib/models/{MODEL}',
    'micropython_config':
        f'{RAW}openmv/micropython/{MICROPYTHON}/extmod/mbedtls/mbedtls_config_common.h',
    'micropython_version_object':
        f'{RAW}openmv/micropython/{MICROPYTHON}/extmod/modtls_mbedtls.c',
    'version': f'{RAW}Mbed-TLS/mbedtls/{MBEDTLS}/include/mbedtls/build_info.h',
    'crypto_api': f'{RAW}Mbed-TLS/mbedtls/{MBEDTLS}/include/mbedtls/sha256.h',
}
REF_DIGESTS = {
    'manifest': 'bf26ac614f29f00ee1ac58d36936d295c8550be853081f8424d1da7dfa485332',
    'model': '808cfdfc0cf3a6fa6f6fa26bfa379ea97c16d5db7334637766e39c3408502e9d',
    'micropython_config': 'e23d9eb67e5dd09a9fbb327bb4f8c8846e9968c2bfdd96d2c118044069235d8f',
    'micropython_version_object': 'f7a23c66568d4e274cdbd7773e2eb82a4d299483f108c57aee1c7a0e7a47ae57',
    'version': '71dcc5a8eb89cfed67796581c879c76da427549504067a4e529084a92a302ad1',
    'crypto_api': 'a2ee050ca15b7598a8d227cac0e0ec9fd6c38615b817737a8007e90b3feab0d9',
}


def digest(data):
    return sha256(data).hexdigest()


def download(url, limit, expected_digest=None):
    with urlopen(url, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit or (expected_digest and digest(data) != expected_digest):
        raise ValueError(f'Unexpected publisher bytes for {url}')
    return data


def source_values(refs):
    path = '{TOP}/lib/models/' + MODEL
    entries = [
        item for item in json.loads(refs['manifest'])['0']['entries']
        if item['type'] == 'tflite' and item['path'] == path
    ]
    if len(entries) != 1 or entries[0]['alignment'] != 16:
        raise ValueError('Expected one OpenMV4P partition-0 declaration with alignment 16')
    if refs['model'][4:8] != b'TFL3':
        raise ValueError('Reference model is not a TFLite file')
    version = re.search(rb'^#define MBEDTLS_VERSION_STRING\s+"(\d+\.\d+\.\d+)"', refs['version'], re.M)
    if not version or not re.search(rb'^#define MBEDTLS_SHA256_C\s*$', refs['micropython_config'], re.M):
        raise ValueError('Pinned source no longer declares the selected version and SHA-256 support')
    if b'MP_DEFINE_STR_OBJ(mbedtls_version_obj, MBEDTLS_VERSION_STRING_FULL)' not in refs['micropython_version_object']:
        raise ValueError('Pinned source does not bind the observed version symbol')
    if b'int mbedtls_sha256(' not in refs['crypto_api'] or b'SHA-256' not in refs['crypto_api']:
        raise ValueError('Pinned header does not declare the selected SHA-256 API')
    return version[1].decode('ascii'), entries[0]


def find_member(archive, name):
    matches = [
        item for item in archive.infolist()
        if not item.is_dir() and PurePosixPath(item.filename).parts[-2:] == (BOARD, name)
    ]
    if len(matches) != 1:
        raise ValueError(f'Expected one {BOARD}/{name} in the pinned release')
    item = matches[0]
    return item.filename, archive.read(item)


def model_check(reference, member, romfs, alignment):
    result = {'claimed': digest(reference)}
    if romfs is None:
        return {**result, 'status': 'unverifiable', 'reason': 'ROMFS withheld'}
    members = extract_romfs(romfs)
    if MODEL not in members:
        return {**result, 'status': 'unverifiable', 'reason': 'Named model not found in partition 0'}
    offset, model = members[MODEL]
    result.update({
        'observed': digest(model),
        'evidence': {
            'member': member, 'offset': offset, 'length': len(model),
            'container_sha256': digest(romfs), 'aligned': offset % alignment == 0,
        },
    })
    if model == reference and offset % alignment == 0:
        return {**result, 'status': 'verified'}
    return {
        **result, 'status': 'unverifiable',
        'reason': 'The exact reference bytes and declared alignment could not both be established',
    }


def evaluate(refs, archive_bytes):
    if len(archive_bytes) != ARCHIVE_LENGTH or digest(archive_bytes) != ARCHIVE_SHA256:
        raise ValueError('Firmware ZIP does not match the publisher release digest and length')
    version, declaration = source_values(refs)
    with ZipFile(BytesIO(archive_bytes)) as archive:
        elf_member, elf_data = find_member(archive, 'firmware.elf')
        flash_member, flash = find_member(archive, 'firmware.bin')
        model_member, romfs = find_member(archive, 'romfs0.img')
        inventory = [
            item.filename for item in archive.infolist()
            if not item.is_dir() and BOARD in PurePosixPath(item.filename).parts[:-1]
        ]
    elf = ELFFile(BytesIO(elf_data))
    if elf.elfclass != 32 or not elf.little_endian or elf.header['e_machine'] != 'EM_ARM':
        raise ValueError('Expected a 32-bit little-endian ARM ELF')

    software = compare(version, software_version, elf, flash)
    crypto = compare('SHA-256', crypto_capability, elf, flash)
    model = model_check(refs['model'], model_member, romfs, declaration['alignment'])
    controls = {
        'flash_withheld': {
            'software': compare(version, software_version, elf, b''),
            'crypto_compiled_symbol': compare('SHA-256', crypto_capability, elf, b''),
        },
        'romfs_withheld': model_check(refs['model'], model_member, None, declaration['alignment']),
    }
    return {
        'release': 'v5.0.1',
        'board': BOARD,
        'release_archive': {'url': ARCHIVE_URL, 'sha256': ARCHIVE_SHA256, 'length': ARCHIVE_LENGTH},
        'source_pins': {'openmv': OPENMV, 'micropython': MICROPYTHON, 'mbedtls': MBEDTLS},
        'source_references': {
            name: {'url': url, 'sha256': digest(refs[name])} for name, url in REF_URLS.items()
        },
        'publisher_model_declaration': declaration,
        'archive_board_members': inventory,
        'observed_artifacts': {
            name: {'sha256': digest(data), 'length': len(data)}
            for name, data in ((elf_member, elf_data), (flash_member, flash), (model_member, romfs))
        },
        'selected_checks': {
            'software': software, 'crypto_compiled_symbol': crypto, 'ai_model_packaging': model,
        },
        'author_evidence_withholding_controls': controls,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    refs = {
        name: download(url, 1_000_000, REF_DIGESTS[name]) for name, url in REF_URLS.items()
    }
    archive = download(ARCHIVE_URL, ARCHIVE_LENGTH, ARCHIVE_SHA256)
    report = evaluate(refs, archive)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({name: check['status'] for name, check in report['selected_checks'].items()}))
    controls = report['author_evidence_withholding_controls']
    if not all(check['status'] == 'unverifiable' for check in controls['flash_withheld'].values()):
        return 1
    if controls['romfs_withheld']['status'] != 'unverifiable':
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
