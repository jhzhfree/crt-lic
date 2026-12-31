"""Command line for offline license administration."""
import argparse
import base64
import getpass
import json
import os
import stat
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .runtime import MAX_LICENSE, PRODUCT, LicenseError, authorize, canonical, hardware_code, require_composite, validate, verify_license


def password(path, confirm=False):
    if path:
        with path.open('rb') as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
                raise ValueError('口令文件必须是仅所有者可读的普通文件（建议权限 0600）')
            secret = stream.read(1026).rstrip(b'\r\n')
    else:
        if not sys.stdin.isatty():
            raise ValueError('请在交互终端输入口令或使用 --password-file')
        secret = getpass.getpass('签发私钥口令：').encode()
        if confirm and secret != getpass.getpass('再次输入口令：').encode():
            raise ValueError('两次口令不同')
    if not 12 <= len(secret) <= 1023:
        raise ValueError('口令长度须为 12 至 1023 字节')
    return secret


def write_new(path, data):
    with path.open('xb') as stream:
        stream.write(data)


def parse_time(text):
    moment = datetime.fromisoformat(text.replace('Z', '+00:00'))
    if moment.tzinfo is None:
        raise ValueError('到期时间必须包含时区，例如 2030-01-01T00:00:00+08:00')
    return int(moment.timestamp())


def issue(key, *, licensee, hardware, users, resources, expires, features, product=PRODUCT):
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('需要 Ed25519 签发私钥')
    claims = dict(version=1, license_id=uuid.uuid4().hex, product=product, licensee=licensee,
                  hardware=hardware, max_users=users, max_resources=resources,
                  issued_at=int(time.time()), expires_at=expires, features=features)
    require_composite(hardware)
    validate(claims)
    signature = base64.b64encode(key.sign(canonical(claims))).decode('ascii')
    document = canonical(dict(claims=claims, signature=signature)) + b'\n'
    if len(document) > MAX_LICENSE:
        raise ValueError('授权文件过大')
    return document


def cli():
    parser = argparse.ArgumentParser(prog='crt-lic', description='硬件绑定离线授权工具')
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('fingerprint', help='读取本机硬件特征码')
    generate = commands.add_parser('keygen', help='创建签发密钥对（拒绝覆盖已有文件）')
    sign = commands.add_parser('issue', help='签发授权文件')
    verify = commands.add_parser('verify', help='验签、校验产品、机器和有效期')
    check = commands.add_parser('check', help='按实际业务用量判断功能是否可用')
    for command in (sign, generate):
        command.add_argument('--private', required=True, type=Path)
        command.add_argument('--password-file', type=Path, help='自动化签发用的口令文件，默认交互输入')
    for command in (generate, verify, check):
        command.add_argument('--public', required=True, type=Path)
    for command in (sign, verify, check):
        command.add_argument('--product', default=PRODUCT)
    for command in (verify, check):
        command.add_argument('--license', required=True, type=Path)
    for command in (sign, check):
        command.add_argument('--users', required=True, type=int)
        command.add_argument('--resources', required=True, type=int)
    sign.add_argument('--licensee', required=True, help='授权客户或组织')
    sign.add_argument('--hardware', required=True, help='目标主机的 HW2 特征码（至少两类硬件）')
    sign.add_argument('--expires', required=True, help='包含时区的 ISO 8601 时间')
    sign.add_argument('--feature', action='append', required=True, help='功能标识，可重复指定')
    sign.add_argument('--out', required=True, type=Path)
    verify.add_argument('--hardware', help='签发端复核指定机器的授权，省略则校验本机')
    check.add_argument('--feature', required=True)
    args = parser.parse_args()
    if args.action == 'fingerprint':
        code = hardware_code()
        require_composite(code)
        print(code)
    elif args.action == 'keygen':
        if args.private.resolve() == args.public.resolve() or args.public.exists():
            raise ValueError('请为公钥和私钥分别指定未使用的路径')
        key = Ed25519PrivateKey.generate()
        secret = password(args.password_file, confirm=True)
        write_new(args.private, key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8,
                                                 pem.BestAvailableEncryption(secret)))
        write_new(args.public, key.public_key().public_bytes(pem.Encoding.PEM, pem.PublicFormat.SubjectPublicKeyInfo))
        print('密钥已创建。仅将公钥部署到接入系统。')
    elif args.action == 'issue':
        key = pem.load_pem_private_key(args.private.read_bytes(), password(args.password_file))
        document = issue(key, licensee=args.licensee, hardware=args.hardware, users=args.users,
                         resources=args.resources, expires=parse_time(args.expires), features=args.feature,
                         product=args.product)
        write_new(args.out, document)
        print(args.out)
    else:
        with args.license.open('rb') as stream:
            data = stream.read(MAX_LICENSE + 1)
        public = args.public.read_bytes()
        if args.action == 'verify':
            claims = verify_license(data, public, product=args.product, hardware=args.hardware)
        else:
            claims = authorize(data, public, product=args.product, feature=args.feature,
                               users=args.users, resources=args.resources)
        print(json.dumps(dict(valid=True, claims=claims,
                              expires_utc=datetime.fromtimestamp(claims['expires_at'], timezone.utc).isoformat()),
                         ensure_ascii=False))


def main():
    previous = os.umask(0o077)
    try:
        cli()
    except (OSError, ValueError, TypeError, EOFError) as error:
        print(json.dumps(dict(valid=False, reason=str(error)), ensure_ascii=False), file=sys.stderr)
        return 1 if isinstance(error, LicenseError) else 2
    finally:
        os.umask(previous)
    return 0


if __name__ == '__main__':
    sys.exit(main())
