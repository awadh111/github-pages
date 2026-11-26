"""واجهة سطر الأوامر."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import urllib.parse

from . import __version__
from .models import SEVERITIES, SEVERITY_AR, severity_rank
from .report import WRITERS, executive_summary
from .scanner import ScanError, normalize_target, scan

CHECK_NAMES = ["tls", "headers", "cookies", "cors", "methods", "exposure", "content"]

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;91m", "medium": "\033[1;93m", "low": "\033[1;94m",
          "info": "\033[90m", "reset": "\033[0m", "bold": "\033[1m", "green": "\033[1;92m"}

BANNER = r"""
 __        __   _     ____                ____
 \ \      / /__| |__ / ___|  ___  ___    / ___|  ___ __ _ _ __  _ __   ___ _ __
  \ \ /\ / / _ \ '_ \\___ \ / _ \/ __|   \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
   \ V  V /  __/ |_) |___) |  __/ (__     ___) | (_| (_| | | | | | | |  __/ |
    \_/\_/ \___|_.__/|____/ \___|\___|   |____/ \___\__,_|_| |_|_| |_|\___|_|
"""

AUTH_TEXT = (
    "⚠️  تنبيه قانوني: فحص المواقع دون إذن مالكها قد يكون مخالفاً للقانون.\n"
    "    استخدم هذه الأداة فقط على مواقع تملكها أو لديك تصريح مكتوب بفحصها."
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="websec-scanner",
        description="فحص أمني لموقع ويب وكشف الثغرات الشائعة وإعداد تقرير إصلاح باللغة العربية.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="أمثلة:\n"
               "  python -m websec_scanner https://example.com --authorized\n"
               "  python -m websec_scanner example.com --authorized --active --format html,json -o reports\n"
               "  python -m websec_scanner https://staging.example.com --authorized --fail-on high   # للاستخدام في CI",
    )
    p.add_argument("target", help="عنوان الموقع المراد فحصه (مثال: https://example.com)")
    p.add_argument("--authorized", "--i-have-permission", dest="authorized", action="store_true",
                   help="أؤكد أنني أملك الموقع أو لديّ تصريح بفحصه (مطلوب للتشغيل غير التفاعلي)")
    p.add_argument("-o", "--output", default="reports", help="مجلد حفظ التقارير (الافتراضي: reports)")
    p.add_argument("-f", "--format", default="html,md,json", help="صيغ التقرير: html,md,json (الافتراضي: الكل)")
    p.add_argument("--max-pages", type=int, default=20, help="أقصى عدد صفحات للزحف (الافتراضي: 20)")
    p.add_argument("--max-depth", type=int, default=3, help="أقصى عمق للزحف (الافتراضي: 3)")
    p.add_argument("--max-requests", type=int, default=400, help="أقصى عدد طلبات HTTP (الافتراضي: 400)")
    p.add_argument("--delay", type=float, default=0.1, help="التأخير بين الطلبات بالثواني (الافتراضي: 0.1)")
    p.add_argument("--timeout", type=float, default=10.0, help="مهلة كل طلب بالثواني (الافتراضي: 10)")
    p.add_argument("--active", action="store_true",
                   help="تفعيل فحوص الحقن الخفيفة (XSS/SQLi) على معاملات GET الموجودة — تُرسل حمولات غير ضارة")
    p.add_argument("--skip", default="", help=f"تخطي فحوص محددة مفصولة بفواصل: {','.join(CHECK_NAMES)}")
    p.add_argument("--fail-on", choices=SEVERITIES, help="إنهاء البرنامج برمز 2 إذا وُجدت ثغرة بهذه الخطورة أو أعلى (مفيد في CI)")
    p.add_argument("-q", "--quiet", action="store_true", help="إخفاء تفاصيل التقدّم")
    p.add_argument("--no-color", action="store_true", help="تعطيل الألوان")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def confirm_authorization(args, target: str) -> bool:
    print(AUTH_TEXT, file=sys.stderr)
    if args.authorized:
        return True
    if not sys.stdin.isatty():
        print("\n✖ يجب تمرير الخيار --authorized للتأكيد على امتلاك تصريح الفحص.", file=sys.stderr)
        return False
    host = urllib.parse.urlsplit(target).hostname
    ans = input(f"\nهل تملك الموقع {host} أو لديك تصريح بفحصه؟ اكتب «نعم» أو yes للمتابعة: ").strip().lower()
    return ans in ("نعم", "yes", "y")


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    color = sys.stdout.isatty() and not args.no_color and os.environ.get("NO_COLOR") is None
    C = (lambda k: COLORS[k]) if color else (lambda k: "")

    try:
        target = normalize_target(args.target)
    except ScanError as e:
        print(f"✖ {e}", file=sys.stderr)
        return 1

    formats = [f.strip().lower() for f in args.format.split(",") if f.strip()]
    bad = [f for f in formats if f not in WRITERS]
    if bad or not formats:
        print(f"✖ صيغة غير مدعومة: {', '.join(bad) or '—'} (المتاح: html, md, json)", file=sys.stderr)
        return 1
    skip = [s.strip() for s in args.skip.split(",") if s.strip()]
    unknown = [s for s in skip if s not in CHECK_NAMES + ["active"]]
    if unknown:
        print(f"✖ فحوص غير معروفة: {', '.join(unknown)}", file=sys.stderr)
        return 1

    if not args.quiet:
        print(BANNER, file=sys.stderr)
        print(f"  WebSec Scanner {__version__}\n", file=sys.stderr)
    if not confirm_authorization(args, target):
        return 1

    log = (lambda m: None) if args.quiet else (lambda m: print(m, file=sys.stderr))
    try:
        result = scan(args.target, max_pages=args.max_pages, max_depth=args.max_depth, timeout=args.timeout,
                      delay=args.delay, max_requests=args.max_requests, active=args.active, skip=skip, log=log)
    except ScanError as e:
        print(f"✖ {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n✖ أُلغي الفحص.", file=sys.stderr)
        return 130

    # ملخص في الطرفية
    c = result.counts()
    print()
    print(f"{C('bold')}النتيجة: {result.score()}/100 — التقدير {result.grade()}{C('reset')}")
    print("  " + "  ".join(f"{C(s)}{SEVERITY_AR[s]}: {c[s]}{C('reset')}" for s in SEVERITIES))
    print()
    for f in result.sorted_findings():
        print(f"  {C(f.severity)}[{f.severity_ar}]{C('reset')} {f.title}")
    print()
    print(executive_summary(result))

    os.makedirs(args.output, exist_ok=True)
    host = (urllib.parse.urlsplit(result.target).hostname or "site").replace(":", "_")
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    print()
    for fmt in formats:
        fn, ext = WRITERS[fmt]
        path = os.path.join(args.output, f"websec-{host}-{stamp}.{ext}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(fn(result))
        print(f"{C('green')}✔{C('reset')} التقرير: {path}")

    if args.fail_on:
        threshold = severity_rank(args.fail_on)
        if any(severity_rank(f.severity) <= threshold for f in result.findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
