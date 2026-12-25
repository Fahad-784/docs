#!/usr/bin/env python3
"""الوكيل: يفحص مجلدًا دوريًا ويرسل البصمات فقط.

  FIM_TOKEN=... python agent.py المجلد --server https://host:8443
يتطلب وجود integrity_check.py بجانبه.
"""
import argparse, fnmatch, json, os, sys, time, urllib.parse, urllib.request

from integrity_check import scan


def main():
    p = argparse.ArgumentParser()
    p.add_argument("folder")
    p.add_argument("--server", default="http://127.0.0.1:8443")
    p.add_argument("--every", type=int, default=300, help="ثوانٍ بين الفحوص")
    p.add_argument("--cafile", help="شهادة الخادم إن كانت موقّعة ذاتيًا")
    p.add_argument("--once", action="store_true")
    p.add_argument("--exclude", action="append", default=[],
                   help='نمط يُتجاهل مثل "*.log" أو "cache/*" (يمكن تكراره)')
    args = p.parse_args()

    def keep(found):
        return {name: value for name, value in found.items()
                if not any(fnmatch.fnmatch(name.replace(os.sep, "/"), pattern)
                           for pattern in args.exclude)}

    url = urllib.parse.urlsplit(args.server)
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "localhost"):
        p.error("يجب استخدام https")
    token = os.getenv("FIM_TOKEN") or p.error("المتغير FIM_TOKEN مفقود")
    context = None
    if args.cafile:
        import ssl
        context = ssl.create_default_context(cafile=args.cafile)

    while True:
        try:
            if not os.path.isdir(args.folder):
                entries, errors = {}, {".": "المجلد غير موجود"}
            else:
                entries, errors = map(keep, scan(args.folder, ""))
            request = urllib.request.Request(
                args.server.rstrip("/") + "/report",
                data=json.dumps({"entries": entries, "errors": errors}).encode(),
                headers={"Authorization": f"Bearer {token}"})
            urllib.request.urlopen(request, timeout=30, context=context).close()
        except OSError as e:
            print(f"تعذّر الإرسال: {e}", file=sys.stderr)
            if args.once:
                sys.exit(1)
        if args.once:
            return
        time.sleep(args.every)


if __name__ == "__main__":
    main()
