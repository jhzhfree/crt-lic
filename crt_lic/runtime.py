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


def hardware_code(sysfs=Path('/sys')):
    """Prefer SMBIOS product UUID, then board serial, then permanent device MAC."""
    dmi = sysfs / 'class/dmi/id'
    try:
        uid = uuid.UUID(_identifier(dmi / 'product_uuid'))
        if uid.int not in (0, (1 << 128) - 1):
            return _code('uuid', uid.hex)
    except ValueError:
        pass
    for kind, path in [('board', dmi / 'board_serial'), ('dt', sysfs / 'firmware/devicetree/base/serial-number')]:
        serial = _identifier(path)
        if (len(serial) >= 5 and len(set(serial)) > 1 and serial not in
                {'unknown', 'default string', 'not specified', 'not available', 'to be filled by o.e.m.',
                 'system serial number', '0123456789', '123456789', '1234567890'}):
            return _code(kind, serial)
    macs = []
    for dev in (sysfs / 'class/net').glob('*'):
        if (dev / 'device').exists() and _identifier(dev / 'addr_assign_type') == '0':
            mac = _identifier(dev / 'address')
            if re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac) and mac not in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff'):
                macs.append(mac)
    if macs:
        return _code('nic', min(macs))
    raise LicenseError('hardware_unavailable')


def _code(kind, value):
    digest = hashlib.sha256(f'crt-lic:1:{kind}:{value}'.encode('ascii')).hexdigest()
    return 'HW1-' + digest.upper()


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
    for key in ('product', 'hardware', 'licensee', 'license_id'):
        value = claims[key]
        if not isinstance(value, str) or not value.strip() or not value.isprintable() or len(value) > 200:
            raise LicenseError('invalid_' + key)
    if not re.fullmatch('HW1-[0-9A-F]{64}', claims['hardware']):
        raise LicenseError('invalid_hardware')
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
    if claims['hardware'] != (hardware_code() if hardware is None else hardware):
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
