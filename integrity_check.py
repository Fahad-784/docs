#!/usr/bin/env python3
"""كاشف تغيّر الملفات: يحفظ بصمات SHA-256 لمجلد ثم يقارنها لاحقًا.

  python integrity_check.py init  المجلد [-b baseline.json] [--force]
  python integrity_check.py check المجلد [-b baseline.json]

ملف البصمات موقّع بـ HMAC بكلمة مرور، فيُكتشف أي تلاعب به.
رمز الخروج: 0 لا تغيير، 1 وُجدت تغييرات، 2 خطأ.
"""
import argparse
import getpass
import hashlib
import hmac
import json
import os
import stat
import sys


def file_hash(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def scan(root: str, skip: str):
    entries, errors = {}, {}

    def on_error(e):
        errors[os.path.relpath(e.filename, root)] = e.strerror

    for folder, dirs, files in os.walk(root, onerror=on_error):
        links = [d for d in dirs if os.path.islink(os.path.join(folder, d))]
        for name in files + links:
            path = os.path.join(folder, name)
            if os.path.realpath(path) == skip and not os.path.islink(path):
                continue
            rel = os.path.relpath(path, root)
            try:
                mode = os.lstat(path).st_mode
                if stat.S_ISLNK(mode):
                    entries[rel] = "link:" + os.readlink(path)
                elif stat.S_ISREG(mode):
                    entries[rel] = "sha256:" + file_hash(path)
                else:
                    entries[rel] = "special"
            except OSError as e:
                errors[rel] = e.strerror
    return entries, errors


def sign(entries: dict, password: str, salt: bytes) -> str:
    key = hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1,
                         maxmem=256 * 1024 * 1024, dklen=32)
    payload = json.dumps(entries, sort_keys=True).encode()
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def safe(name: str) -> str:
    # يمنع أسماء الملفات الخبيثة من العبث بمخرجات الطرفية
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in name)


def report(title: str, names) -> None:
    if names:
        print(f"\n{title} ({len(names)}):")
        for n in sorted(names):
            print("  " + safe(n))


def init(root, baseline, password, force):
    entries, errors = scan(root, os.path.realpath(baseline))
    if errors:
        report("تعذّرت قراءتها", errors)
        raise ValueError("لم تُحفظ البصمات لأن الفحص غير كامل")
    salt = os.urandom(16)
    data = {"salt": salt.hex(), "entries": entries,
            "hmac": sign(entries, password, salt)}
    with open(baseline, "w" if force else "x", encoding="utf-8") as f:
        json.dump(data, f)
    print(f"حُفظت بصمات {len(entries)} ملف في: {baseline}")
    return 0


def check(root, baseline, password):
    with open(baseline, encoding="utf-8") as f:
        data = json.load(f)
    try:
        old, salt, mac = data["entries"], bytes.fromhex(data["salt"]), data["hmac"]
        valid = hmac.compare_digest(sign(old, password, salt), mac)
    except (KeyError, TypeError):
        raise ValueError("ملف البصمات تالف") from None
    if not valid:
        raise ValueError("كلمة المرور خاطئة أو تم التلاعب بملف البصمات")

    new, errors = scan(root, os.path.realpath(baseline))
    added = new.keys() - old.keys()
    # ما تعذّرت قراءته لا يُحسب محذوفًا
    deleted = {
        n for n in old.keys() - new.keys()
        if not any(e == "." or n == e or n.startswith(e + os.sep) for e in errors)
    }
    modified = {n for n in old.keys() & new.keys() if old[n] != new[n]}

    report("أُضيفت", added)
    report("حُذفت", deleted)
    report("عُدّلت", modified)
    report("تعذّرت قراءتها", errors)
    if errors:
        return 2
    if added or deleted or modified:
        return 1
    print("لا توجد تغييرات.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="كاشف تغيّر الملفات")
    parser.add_argument("command", choices=["init", "check"])
    parser.add_argument("folder")
    parser.add_argument("-b", "--baseline", default="baseline.json")
    parser.add_argument("--force", action="store_true", help="استبدال البصمات القديمة")
    args = parser.parse_args()
    try:
        if not os.path.isdir(args.folder):
            raise ValueError("المجلد غير موجود")
        password = getpass.getpass("كلمة المرور: ")
        if not password:
            raise ValueError("كلمة المرور فارغة")
        if args.command == "init":
            if password != getpass.getpass("أعد كتابتها: "):
                raise ValueError("كلمتا المرور غير متطابقتين")
            code = init(args.folder, args.baseline, password, args.force)
        else:
            code = check(args.folder, args.baseline, password)
    except (OSError, ValueError) as e:
        print(f"خطأ: {e}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
