"""crt-lic v1 offline verifier. This module contains no signing keys or issuance code."""
import base64
import binascii
import hashlib
import json
import re
import time
import uuid
from pathlib import Path

PRODUCT = 'system-platform'
MAX_LICENSE = 65536


class LicenseError(ValueError):
    pass


def _identifier(path):
    try:
        return path.read_text(encoding='ascii').strip(' \t\r\n\x00').lower()
    except (OSError, UnicodeError):
        return ''


WEIGHTS = {'U': 40, 'B': 25, 'D': 20, 'N': 15}


def _disk_serials(sysfs):
    for disk in (sysfs / 'class/block').glob('*'):
        if (disk / 'partition').exists() or _identifier(disk / 'removable') == '1':
            continue
        serial = _identifier(disk / 'device/serial') or _identifier(disk / 'serial')
        if not serial and sysfs == Path('/sys'):
            # SATA/SCSI drives often expose their serial only through udev.
            dev = _identifier(disk / 'dev')
            if re.fullmatch(r'\d+:\d+', dev):
                data = _identifier(Path('/run/udev/data') / ('b' + dev))
                serial = next((line.partition('=')[2] for line in data.splitlines()
                               if line.startswith('e:id_serial_short=')), '')
        if len(serial) >= 4 and len(set(serial)) > 1 and serial not in ('unknown', 'none', 'not specified'):
            yield serial


def hardware_code(sysfs=Path('/sys')):
    """Keep independent digests so the verifier can tolerate hardware replacement."""
    parts = {}
    dmi = sysfs / 'class/dmi/id'
    try:
        uid = uuid.UUID(_identifier(dmi / 'product_uuid'))
        if uid.int not in (0, (1 << 128) - 1):
            parts['U'] = _code('uuid', uid.hex)
    except ValueError:
        pass
    for kind, path in [('board', dmi / 'board_serial'), ('dt', sysfs / 'firmware/devicetree/base/serial-number')]:
        serial = _identifier(path)
        if (len(serial) >= 5 and len(set(serial)) > 1 and serial not in
                {'unknown', 'default string', 'not specified', 'not available', 'to be filled by o.e.m.',
                 'system serial number', '0123456789', '123456789', '1234567890'}):
            parts['B'] = _code(kind, serial)
            break
    disk = min(_disk_serials(sysfs), default=None)
    if disk:
        parts['D'] = _code('disk', disk)
    macs = []
    for dev in (sysfs / 'class/net').glob('*'):
        if (dev / 'device').exists() and _identifier(dev / 'addr_assign_type') == '0':
            mac = _identifier(dev / 'address')
            if re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac) and mac not in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff'):
                macs.append(mac)
    if macs:
        parts['N'] = _code('nic', min(macs))
    if not parts:
        raise LicenseError('hardware_unavailable')
    return 'HW2-' + '.'.join(k + v for k, v in parts.items())


def _parts(code):
    if not isinstance(code, str) or not code.startswith('HW2-') or len(code) > 267:
        raise LicenseError('invalid_hardware')
    tokens = code[4:].split('.')
    if any(not re.fullmatch('[UBDN][0-9A-F]{64}', token) for token in tokens):
        raise LicenseError('invalid_hardware')
    parts = {token[0]: token[1:] for token in tokens}
    if list(parts) != [k for k in WEIGHTS if k in parts] or len(parts) != len(tokens):
        raise LicenseError('invalid_hardware')
    return parts


def require_composite(code):
    if len(_parts(code)) < 2:
        raise LicenseError('insufficient_hardware')


def _matches(bound, current):
    if bound.startswith('HW1-'):
        if current == bound:
            return True
        if not isinstance(current, str) or not current.startswith('HW2-'):
            return False
        # Preserve the original UUID, board/device tree, NIC priority.
        actual = _parts(current)
        return bound[4:] == next((actual[k] for k in 'UBN' if k in actual), None)
    expected = _parts(bound)
    actual = _parts(current)
    matched = [k for k in expected if expected[k] == actual.get(k)]
    total = sum(WEIGHTS[k] for k in expected)
    return len(matched) >= 2 and 100 * sum(WEIGHTS[k] for k in matched) >= 70 * total


def _code(kind, value):
    digest = hashlib.sha256(f'crt-lic:1:{kind}:{value}'.encode('ascii')).hexdigest()
    return digest.upper()


def canonical(claims):
    return json.dumps(claims, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise LicenseError('invalid_license')
    return obj


def validate(claims):
    fields = {'version', 'license_id', 'product', 'hardware', 'licensee', 'max_users', 'max_resources',
              'issued_at', 'expires_at', 'features'}
    if type(claims) is not dict or set(claims) != fields:
        raise LicenseError('invalid_license')
    for key in ('product', 'licensee', 'license_id'):
        value = claims[key]
        if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value) > 200:
            raise LicenseError('invalid_' + key)
    hardware = claims['hardware']
    if not isinstance(hardware, str) or not re.fullmatch('HW1-[0-9A-F]{64}', hardware):
        require_composite(hardware)
    for key in ('version', 'max_users', 'max_resources', 'issued_at', 'expires_at'):
        if type(claims[key]) is not int or not 0 < claims[key] <= 253402300799:
            raise LicenseError('invalid_' + key)
    if claims['version'] != 1 or claims['expires_at'] <= claims['issued_at']:
        raise LicenseError('invalid_license')
    features = claims['features']
    if (not isinstance(features, list) or not 1 <= len(features) <= 100
            or not all(isinstance(f, str) and re.fullmatch('[a-z][a-z0-9_.-]{0,63}', f) for f in features)
            or len(set(features)) != len(features)):
        raise LicenseError('invalid_features')


def verify_license(document: bytes, public_key: bytes, *, product=PRODUCT, hardware=None):
    """Verify against a trusted PEM public key and the current host unless explicitly supplied."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise LicenseError('missing_cryptography') from exc
    if not isinstance(document, bytes) or len(document) > MAX_LICENSE:
        raise LicenseError('invalid_license')
    try:
        key = load_pem_public_key(public_key)
        if not isinstance(key, Ed25519PublicKey):
            raise LicenseError('invalid_key')
    except (ValueError, TypeError) as exc:
        raise LicenseError('invalid_key') from exc
    try:
        envelope = json.loads(document.decode('utf-8'), object_pairs_hook=_unique)
        if type(envelope) is not dict or set(envelope) != {'claims', 'signature'}:
            raise LicenseError('invalid_license')
        claims = envelope['claims']
        signature = base64.b64decode(envelope['signature'], validate=True)
        key.verify(signature, canonical(claims))
    except InvalidSignature as exc:
        raise LicenseError('bad_signature') from exc
    except (TypeError, ValueError, RecursionError, binascii.Error) as exc:
        raise LicenseError('invalid_license') from exc
    validate(claims)
    if claims['product'] != product:
        raise LicenseError('wrong_product')
    if not _matches(claims['hardware'], hardware_code() if hardware is None else hardware):
        raise LicenseError('wrong_hardware')
    now = int(time.time())
    if now < claims['issued_at']:
        raise LicenseError('not_yet_valid')
    if now >= claims['expires_at']:
        raise LicenseError('expired')
    return claims


def authorize(document, public_key, *, feature, users, resources, product=PRODUCT):
    """Pass prospective totals, including the requested operation."""
    claims = verify_license(document, public_key, product=product)
    if feature not in claims['features']:
        raise LicenseError('feature_disabled')
    for name, count in [('users', users), ('resources', resources)]:
        if type(count) is not int or count < 0 or count > claims['max_' + name]:
            raise LicenseError(name + '_exceeded')
    return claims
