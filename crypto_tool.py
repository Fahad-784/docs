#!/usr/bin/env python3
"""تشفير النصوص والملفات بكلمة مرور (AES-256-GCM مع اشتقاق المفتاح بـ scrypt).

التثبيت: pip install cryptography
"""
import argparse
import base64
import getpass
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CT01"
SALT_LEN, NONCE_LEN, TAG_LEN = 16, 12, 16


def derive_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def encrypt(data: bytes, password: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    ciphertext = AESGCM(derive_key(password, salt)).encrypt(nonce, data, MAGIC)
    return MAGIC + salt + nonce + ciphertext


def decrypt(blob: bytes, password: str) -> bytes:
    header = len(MAGIC) + SALT_LEN + NONCE_LEN
    if len(blob) < header + TAG_LEN or not blob.startswith(MAGIC):
        raise ValueError("البيانات ليست بصيغة هذه الأداة")
    salt = blob[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = blob[len(MAGIC) + SALT_LEN:header]
    try:
        return AESGCM(derive_key(password, salt)).decrypt(nonce, blob[header:], MAGIC)
    except InvalidTag:
        raise ValueError("كلمة المرور خاطئة أو البيانات تالفة") from None


def ask_password(confirm: bool) -> str:
    password = getpass.getpass("كلمة المرور: ")
    if not password:
        raise ValueError("كلمة المرور فارغة")
    if confirm and password != getpass.getpass("أعد كتابة كلمة المرور: "):
        raise ValueError("كلمتا المرور غير متطابقتين")
    return password


def write_new(path: str, data: bytes) -> None:
    # الوضع "xb" يمنع الكتابة فوق ملف موجود
    with open(path, "xb") as f:
        f.write(data)


def main() -> None:
    parser = argparse.ArgumentParser(description="أداة تشفير النصوص والملفات")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("encrypt-text", "decrypt-text"):
        sub.add_parser(name).add_argument("text")
    for name in ("encrypt-file", "decrypt-file"):
        p = sub.add_parser(name)
        p.add_argument("path")
        p.add_argument("-o", "--output", help="اسم ملف الناتج")
    args = parser.parse_args()

    try:
        password = ask_password(confirm=args.command.startswith("encrypt"))
        if args.command == "encrypt-text":
            print(base64.b64encode(encrypt(args.text.encode(), password)).decode())
        elif args.command == "decrypt-text":
            blob = base64.b64decode(args.text, validate=True)
            print(decrypt(blob, password).decode())
        else:
            with open(args.path, "rb") as f:
                data = f.read()
            if args.command == "encrypt-file":
                out = args.output or args.path + ".enc"
                write_new(out, encrypt(data, password))
            else:
                out = args.output or (
                    args.path[:-4] if args.path.endswith(".enc") else args.path + ".dec"
                )
                write_new(out, decrypt(data, password))
            print(f"تم الحفظ في: {out}")
    except FileExistsError as e:
        sys.exit(f"خطأ: الملف موجود مسبقًا: {e.filename} (استخدم -o لاختيار اسم آخر)")
    except (OSError, ValueError) as e:
        sys.exit(f"خطأ: {e}")


if __name__ == "__main__":
    main()
