"""Check evidence classification without any publisher downloads."""

from io import BytesIO
import json
from unittest import TestCase
from unittest.mock import patch
from zipfile import ZipFile

from openmv_release import BOARD, MODEL, find_member, model_check, source_values


class OpenMVHoldoutTests(TestCase):
    def test_pinned_source_declaration(self):
        entry = {'path': '{TOP}/lib/models/' + MODEL, 'type': 'tflite', 'alignment': 16}
        references = {
            'manifest': json.dumps({'0': {'entries': [entry]}}).encode(),
            'model': b'\0\0\0\0TFL3',
            'version': b'#define MBEDTLS_VERSION_STRING "3.6.2"',
            'micropython_config': b'#define MBEDTLS_SHA256_C\n',
            'micropython_version_object':
                b'MP_DEFINE_STR_OBJ(mbedtls_version_obj, MBEDTLS_VERSION_STRING_FULL)',
            'crypto_api': b'/** SHA-256 */ int mbedtls_sha256(',
        }
        self.assertEqual(source_values(references), ('3.6.2', entry))
        references['manifest'] = json.dumps({'0': {'entries': [entry, entry]}}).encode()
        with self.assertRaisesRegex(ValueError, 'Expected one'):
            source_values(references)

    def test_board_member_must_be_unique(self):
        stream = BytesIO()
        with ZipFile(stream, 'w') as archive:
            archive.writestr(f'{BOARD}/firmware.bin', b'one')
            archive.writestr(f'other/{BOARD}/firmware.bin', b'two')
        with ZipFile(stream) as archive, self.assertRaisesRegex(ValueError, 'Expected one'):
            find_member(archive, 'firmware.bin')

    def test_model_identity_requires_matching_bytes_and_alignment(self):
        with patch('openmv_release.extract_romfs') as extract:
            for offset, payload, status in (
                (32, b'example', 'verified'),
                (33, b'example', 'unverifiable'),
                (32, b'changed', 'unverifiable'),
            ):
                with self.subTest(offset=offset, payload=payload):
                    extract.return_value = {MODEL: (offset, payload)}
                    record = model_check(b'example', 'romfs0.img', b'fixture', 16)
                    self.assertEqual(record['status'], status)

    def test_withholding_romfs_is_an_abstention(self):
        with patch('openmv_release.extract_romfs') as extract:
            result = model_check(b'example', 'romfs0.img', None, 16)
            self.assertEqual(result['status'], 'unverifiable')
            self.assertNotIn('observed', result)
            extract.assert_not_called()
