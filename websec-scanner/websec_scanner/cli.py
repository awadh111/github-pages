"""واجهة سطر الأوامر بأسلوب أدوات Kali Linux.

  websec -u https://example.com -y          فحص مباشر
  websec -l targets.txt -y -o reports       فحص قائمة أهداف
  websec                                    الوحدة التفاعلية (مثل msfconsole)
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import sys
import urllib.parse
import webbrowser
from dataclasses import dataclass, field
from typing import List, Optional

from . import __version__, term
from .kb import TITLE_EN
from .models import SEVERITIES, ScanResult, severity_rank
from .report import WRITERS, executive_summary
from .scanner import ScanError, normalize_target, scan
from .term import _

CHECKS = {
    "tls": ("التشفير وشهادة TLS", "HTTPS redirect, certificate validity/expiry, TLS 1.0/1.1"),
    "headers": ("ترويسات الأمان", "HSTS, CSP, X-Frame-Options, nosniff, Referrer/Permissions-Policy, version leaks"),
    "cookies": ("ملفات تعريف الارتباط", "Secure / HttpOnly / SameSite flags"),
    "cors": ("CORS", "Origin reflection, credentials, null origin"),
    "methods": ("طرق HTTP", "OPTIONS Allow header, TRACE echo"),
    "exposure": ("الملفات الحساسة", ".git .env .svn backups SQL dumps phpinfo server-status admin panels"),
    "content": ("محتوى الصفحات", "mixed content, forms/CSRF, outdated JS libs, SRI, error leaks, comments, dir listing"),
    "active": ("فحوص نشطة (--active)", "light reflected-XSS and SQL-error probes on existing GET params"),
}


@dataclass
class Options:
    target: str = ""
    output: str = "reports"
    formats: List[str] = field(default_factory=lambda: ["html", "md", "json"])
    max_pages: int = 20
    max_depth: int = 3
    max_requests: int = 400
    delay: float = 0.1
    timeout: float = 10.0
    active: bool = False
    skip: List[str] = field(default_factory=list)
    verbose: bool = False
    quiet: bool = False
    open_report: bool = False


def title_of(f) -> str:
    return TITLE_EN.get(f.id, f.title) if term.lang() == "en" else f.title


def make_logger(opts: Options):
    def log(kind, payload=None):
        if opts.quiet:
            return
        if kind == "finding":
            print(f"    {term.sev_label(payload.severity)} {title_of(payload)}", file=sys.stderr, flush=True)
        elif kind == "info":
            term.info(payload)
        elif kind == "warn":
            term.warn(payload)
        elif kind == "page":
            if opts.verbose:
                term.verbose(_("صفحة: ", "page: ") + payload)
        elif opts.verbose:
            term.verbose(str(payload))
    return log


def write_reports(result: ScanResult, opts: Options) -> List[str]:
    os.makedirs(opts.output, exist_ok=True)
    host = (urllib.parse.urlsplit(result.target).hostname or "site").replace(":", "_")
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    paths = []
    for fmt in opts.formats:
        fn, ext = WRITERS[fmt]
        path = os.path.abspath(os.path.join(opts.output, f"websec-{host}-{stamp}.{ext}"))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(fn(result))
        paths.append(path)
    return paths


def print_summary(result: ScanResult) -> None:
    cnt = result.counts()
    grade_color = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}[result.grade()]
    print(file=sys.stderr)
    term.good(_("اكتمل الفحص", "Scan complete") +
              f" — {len(result.pages_scanned)} " + _("صفحة", "pages") + f", {result.requests_made} " +
              _("طلب", "requests") + f", {result.duration_s:.1f}s")
    print(f"    {_('الدرجة', 'Score')}: {term.c(str(result.score()) + '/100', 'bold')}   "
          f"{_('التقدير', 'Grade')}: {term.c(result.grade(), grade_color)}", file=sys.stderr)
    print("    " + "  ".join(f"{term.sev_label(s)} {cnt[s]}" for s in SEVERITIES), file=sys.stderr)
    if term.lang() == "ar":
        print("\n" + executive_summary(result), file=sys.stderr)
    for n in result.notes:
        term.warn(n)


def run_scan(opts: Options) -> Optional[ScanResult]:
    log = make_logger(opts)
    try:
        result = scan(opts.target, max_pages=opts.max_pages, max_depth=opts.max_depth, timeout=opts.timeout,
                      delay=opts.delay, max_requests=opts.max_requests, active=opts.active, skip=opts.skip, log=log)
    except ScanError as e:
        term.bad(str(e))
        return None
    if not opts.quiet:
        print_summary(result)
    for path in write_reports(result, opts):
        term.good(_("التقرير: ", "Report: ") + path)
        if opts.open_report and path.endswith(".html"):
            webbrowser.open("file://" + path)
    return result


def validate(opts: Options) -> Optional[str]:
    bad_fmt = [f for f in opts.formats if f not in WRITERS]
    if bad_fmt or not opts.formats:
        return _("صيغة غير مدعومة: ", "Unsupported format: ") + (", ".join(bad_fmt) or "-") + " (html, md, json)"
    unknown = [s for s in opts.skip if s not in CHECKS]
    if unknown:
        return _("فحوص غير معروفة: ", "Unknown checks: ") + ", ".join(unknown)
    return None


AUTH_WARNING = ("فحص المواقع دون إذن مالكها قد يكون مخالفاً للقانون. استخدم الأداة فقط على مواقع تملكها أو لديك تصريح بفحصها.",
                "Scanning sites without the owner's permission may be illegal. Only scan sites you own or are authorized to test.")


def ask_authorization(target: str) -> bool:
    host = urllib.parse.urlsplit(target).hostname
    if not sys.stdin.isatty():
        term.bad(_("يجب تمرير الخيار -y / --authorized لتأكيد امتلاك تصريح الفحص.",
                   "Pass -y / --authorized to confirm you are authorized to scan this target."))
        return False
    try:
        ans = input(term.c("[?] ", "magenta") + _(f"هل تملك {host} أو لديك تصريح بفحصه؟ [y/N]: ",
                                                   f"Do you own {host} or have permission to test it? [y/N]: "))
    except EOFError:
        return False
    return ans.strip().lower() in ("y", "yes", "نعم", "ن")


def read_targets(path: str) -> List[str]:
    with open(path, encoding="utf-8") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="websec",
        usage="websec [-h] [-u URL | -l FILE] [options]",
        description="WebSec Scanner — web vulnerability scanner with Arabic remediation reports.\n"
                    "أداة فحص ثغرات المواقع وإعداد تقارير الإصلاح.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  websec -u https://example.com -y\n"
               "  websec -u example.com -y -a -o reports --open\n"
               "  websec -l targets.txt -y -f html,json -q\n"
               "  websec -u https://staging.example.com -y --fail-on high      # CI/CD\n"
               "  websec                                                        # interactive console",
    )
    tg = p.add_argument_group("target")
    tg.add_argument("target", nargs="?", help=argparse.SUPPRESS)
    tg.add_argument("-u", "--url", help="target URL (e.g. https://example.com)")
    tg.add_argument("-l", "--list", metavar="FILE", help="file with one target per line")
    tg.add_argument("-y", "--authorized", "--i-have-permission", dest="authorized", action="store_true",
                    help="confirm you own / are authorized to test the target(s)")

    sc = p.add_argument_group("scan")
    sc.add_argument("-a", "--active", action="store_true", help="enable light XSS / SQLi probes on GET parameters")
    sc.add_argument("-p", "--max-pages", type=int, default=20, metavar="N", help="max pages to crawl (default 20)")
    sc.add_argument("-d", "--max-depth", type=int, default=3, metavar="N", help="max crawl depth (default 3)")
    sc.add_argument("-r", "--max-requests", type=int, default=400, metavar="N", help="max HTTP requests (default 400)")
    sc.add_argument("--delay", type=float, default=0.1, metavar="SEC", help="delay between requests (default 0.1)")
    sc.add_argument("-t", "--timeout", type=float, default=10.0, metavar="SEC", help="request timeout (default 10)")
    sc.add_argument("-s", "--skip", default="", metavar="LIST", help="skip checks, comma separated (see --list-checks)")
    sc.add_argument("--list-checks", action="store_true", help="list available check modules and exit")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", default="reports", metavar="DIR", help="reports directory (default reports)")
    out.add_argument("-f", "--format", default="html,md,json", metavar="FMT", help="html,md,json (default all)")
    out.add_argument("--open", action="store_true", help="open the HTML report in the browser when done")
    out.add_argument("--fail-on", choices=SEVERITIES, help="exit with code 2 if a finding of this severity or higher exists")
    out.add_argument("-v", "--verbose", action="store_true", help="verbose output")
    out.add_argument("-q", "--quiet", action="store_true", help="minimal output")
    out.add_argument("--no-color", action="store_true", help="disable colors")
    out.add_argument("--no-banner", action="store_true", help="do not print the banner")
    out.add_argument("--lang", choices=["auto", "ar", "en"], default="auto",
                     help="console language (default: en on Windows, ar elsewhere). Reports are always Arabic")
    p.add_argument("-i", "--interactive", action="store_true", help="start the interactive console")
    p.add_argument("-V", "--version", action="version", version=f"WebSec Scanner {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    term.set_lang(args.lang)
    term.setup_console(color=not args.no_color)

    if args.list_checks:
        for name, (ar, en) in CHECKS.items():
            print(f"  {term.c(name.ljust(9), 'cyan')} {_(ar, en)}")
        return 0

    targets: List[str] = []
    if args.list:
        try:
            targets = read_targets(args.list)
        except OSError as e:
            term.bad(str(e))
            return 1
    for t in (args.url, args.target):
        if t:
            targets.append(t)

    opts = Options(output=args.output, formats=[f.strip().lower() for f in args.format.split(",") if f.strip()],
                   max_pages=args.max_pages, max_depth=args.max_depth, max_requests=args.max_requests,
                   delay=args.delay, timeout=args.timeout, active=args.active,
                   skip=[s.strip() for s in args.skip.split(",") if s.strip()],
                   verbose=args.verbose, quiet=args.quiet, open_report=args.open)
    err = validate(opts)
    if err:
        term.bad(err)
        return 1

    if args.interactive or not targets:
        if not sys.stdin.isatty() and not args.interactive:
            build_parser().print_usage(sys.stderr)
            term.bad(_("حدد هدفاً عبر -u أو -l", "Specify a target with -u or -l"))
            return 1
        from .console import Console
        return Console(opts).start()

    if not args.quiet and not args.no_banner:
        term.banner(__version__)
    term.warn(_(*AUTH_WARNING))
    for i, t in enumerate(targets):
        try:
            targets[i] = normalize_target(t)
        except ScanError as e:
            term.bad(str(e))
            return 1
    if not args.authorized and not all(ask_authorization(t) for t in targets):
        term.bad(_("أُلغي الفحص: لم يتم تأكيد التصريح.", "Aborted: authorization not confirmed."))
        return 1

    worst = len(SEVERITIES)
    try:
        for t in targets:
            if len(targets) > 1:
                print(file=sys.stderr)
                term.info(term.c(f"=== {t} ===", "bold"))
            opts.target = t
            result = run_scan(opts)
            if result is None:
                if len(targets) == 1:
                    return 1
                continue
            for f in result.findings:
                worst = min(worst, severity_rank(f.severity))
    except KeyboardInterrupt:
        print(file=sys.stderr)
        term.bad(_("أُلغي الفحص بواسطة المستخدم.", "Interrupted by user."))
        return 130

    if args.fail_on and worst <= severity_rank(args.fail_on):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
