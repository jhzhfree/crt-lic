import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from crt_lic import LicenseError, authorize, hardware_code, verify_license
from crt_lic.__main__ import issue, parse_time

U, B, D, N = [k + c * 64 for k, c in zip('UBDN', 'ABCD')]
CODE = 'HW2-' + '.'.join([U, B, D, N])


class LicenseTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        self.args = dict(licensee='示例企业', hardware=CODE, users=10, resources=20, expires=2000, features=['reports'])
        for mock in (patch('crt_lic.runtime.time.time', return_value=1000),
                     patch('crt_lic.runtime.hardware_code', return_value=CODE)):
            mock.start()
            self.addCleanup(mock.stop)
        self.doc = issue(self.key, **self.args)

    def test_quotas(self):
        for users, resources in [(0, 0), (10, 20)]:
            result = authorize(self.doc, self.public, feature='reports', users=users, resources=resources)
            self.assertEqual(result['licensee'], '示例企业')
        for users, resources in [(11, 0), (0, 21), (-1, 0), (True, 1), (0, 1.5)]:
            with self.assertRaisesRegex(LicenseError, 'exceeded'):
                authorize(self.doc, self.public, feature='reports', users=users, resources=resources)
        with self.assertRaisesRegex(LicenseError, 'feature_disabled'):
            authorize(self.doc, self.public, feature='admin', users=0, resources=0)

    def test_wrong_target(self):
        with self.assertRaisesRegex(LicenseError, 'wrong_hardware'):
            verify_license(self.doc, self.public, hardware=CODE.replace(U, 'U' + 'F' * 64))
        with self.assertRaisesRegex(LicenseError, 'wrong_product'):
            verify_license(self.doc, self.public, product='other')

    def test_signed_fields_and_trust(self):
        for field in json.loads(self.doc)['claims']:
            data = json.loads(self.doc)
            data['claims'][field] = 'modified'
            with self.subTest(field=field), self.assertRaisesRegex(LicenseError, 'bad_signature'):
                verify_license(json.dumps(data).encode(), self.public)
        other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        with self.assertRaisesRegex(LicenseError, 'bad_signature'):
            verify_license(self.doc, other)

    def test_malformed(self):
        for data in [b'null', b'{}', b'x' * 65537, b'\xff', b'{"claims":{},"claims":{},"signature":"bad"}']:
            with self.assertRaises(LicenseError):
                verify_license(data, self.public)

    def test_dates(self):
        self.assertEqual(parse_time('2030-01-01T08:00:00+08:00'), parse_time('2030-01-01T00:00:00Z'))
        with self.assertRaises(ValueError):
            parse_time('2030-01-01')
        for timestamp, error in [(999, 'not_yet_valid'), (2000, 'expired')]:
            with patch('time.time', return_value=timestamp), self.assertRaisesRegex(LicenseError, error):
                verify_license(self.doc, self.public)

    def test_invalid_issue(self):
        for changes in [dict(hardware=''), dict(hardware='arbitrary'), dict(users=0), dict(resources=-1),
                        dict(expires=1000), dict(features=[]), dict(licensee='  ')]:
            with self.assertRaises(LicenseError):
                issue(self.key, **{**self.args, **changes})

    def test_hardware_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaisesRegex(LicenseError, 'hardware_unavailable'):
                hardware_code(root)
            nic = root / 'class/net/eth0'
            (nic / 'device').mkdir(parents=True)
            (nic / 'addr_assign_type').write_text('0')
            (nic / 'address').write_text('02:00:00:00:00:01')
            fallback = hardware_code(root)
            dmi = root / 'class/dmi/id'
            dmi.mkdir(parents=True)
            (dmi / 'product_uuid').write_text('01234567-89ab-cdef-0123-456789abcdef')
            code = hardware_code(root)
            self.assertNotEqual(fallback, code)
            (nic / 'address').write_text('02:00:00:00:00:02')
            self.assertNotEqual(code, hardware_code(root))
            self.assertRegex(code, r'^HW2-U[A-F0-9]{64}\.N[A-F0-9]{64}$')
            disk = root / 'class/block/sda/device'
            disk.mkdir(parents=True)
            (disk / 'serial').write_text('disk-12345')
            (dmi / 'board_serial').write_text('board-12345')
            full = hardware_code(root)
            self.assertEqual([v[0] for v in full[4:].split('.')], list('UBDN'))
            self.assertNotIn('12345-', full)
            doc = issue(self.key, **dict(self.args, hardware=full))
            (disk / 'serial').write_text('disk-54321')
            verify_license(doc, self.public, hardware=hardware_code(root))
            (nic / 'address').unlink()
            with self.assertRaisesRegex(LicenseError, 'wrong_hardware'):
                verify_license(doc, self.public, hardware=hardware_code(root))

    def test_weighted_match(self):
        for parts, valid in [([U, B, D], True), ([U, B, N], True), ([U, D, N], True),
                             ([B, D, N], False), ([U, B], False), ([U], False)]:
            with self.subTest(parts=parts):
                current = 'HW2-' + '.'.join(parts)
                if valid:
                    verify_license(self.doc, self.public, hardware=current)
                else:
                    with self.assertRaisesRegex(LicenseError, 'wrong_hardware'):
                        verify_license(self.doc, self.public, hardware=current)

    def test_sparse_baseline(self):
        doc = issue(self.key, **dict(self.args, hardware='HW2-' + U + '.' + N))
        verify_license(doc, self.public, hardware=CODE)
        with self.assertRaisesRegex(LicenseError, 'wrong_hardware'):
            verify_license(doc, self.public, hardware='HW2-' + U)

    def test_reject_weak_or_malformed_binding(self):
        for code in ['HW1-' + 'A' * 64, 'HW2-' + U, 'HW2-' + U + '.' + U,
                     'HW2-' + N + '.' + U, CODE + '.', CODE[:-1]]:
            with self.assertRaises(LicenseError):
                issue(self.key, **dict(self.args, hardware=code))

    def test_cli(self):
        def call(*args, success=True):
            process = subprocess.run([sys.executable, '-m', 'crt_lic', *args], capture_output=True, text=True)
            self.assertEqual(process.returncode == 0, success, process.stderr)
            return process.stdout.strip()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            password = root / 'password'
            password.touch(mode=0o600)
            password.write_bytes(os.urandom(24).hex().encode())
            private, public, output = root / 'key.pem', root / 'public.pem', root / 'test.lic'
            keyargs = ['--password-file', password, '--private', private]
            call('keygen', *keyargs, '--public', public)
            self.assertIn('ENCRYPTED PRIVATE KEY', private.read_text())
            self.assertEqual(private.stat().st_mode & 0o777, 0o600)
            call('keygen', *keyargs, '--public', public, success=False)
            call('issue', *keyargs, '--hardware', CODE, '--licensee', 'test', '--users', '2', '--resources', '4',
                 '--expires', '2099-01-01T00:00:00Z', '--feature', 'reports', '--out', output)
            result = call('verify', '--public', public, '--hardware', CODE, '--license', output)
            self.assertTrue(json.loads(result)['valid'])
