"""الوحدة التفاعلية بأسلوب msfconsole:

  websec > set target https://example.com
  websec(example.com) > set active true
  websec(example.com) > run
  websec(example.com) > show findings
  websec(example.com) > open
"""

from __future__ import annotations

import cmd
import os
import re
import sys
import urllib.parse
import webbrowser

from . import __version__, term
from .cli import CHECKS, AUTH_WARNING, Options, ask_authorization, run_scan, title_of, validate
from .scanner import ScanError, normalize_target
from .term import _

OPTION_HELP = {
    "target": ("الموقع المستهدف", "Target URL"),
    "output": ("مجلد التقارير", "Reports directory"),
    "formats": ("صيغ التقرير html,md,json", "Report formats html,md,json"),
    "max_pages": ("أقصى عدد صفحات للزحف", "Max pages to crawl"),
    "max_depth": ("أقصى عمق للزحف", "Max crawl depth"),
    "max_requests": ("أقصى عدد طلبات", "Max HTTP requests"),
    "delay": ("التأخير بين الطلبات (ثانية)", "Delay between requests (s)"),
    "timeout": ("مهلة الطلب (ثانية)", "Request timeout (s)"),
    "active": ("فحوص XSS/SQLi الخفيفة", "Light XSS/SQLi probes"),
    "skip": ("فحوص مستثناة", "Skipped checks"),
    "verbose": ("مخرجات تفصيلية", "Verbose output"),
    "open_report": ("فتح التقرير تلقائياً", "Open HTML report when done"),
}
ALIASES = {"url": "target", "rhost": "target", "rhosts": "target", "format": "formats", "pages": "max_pages",
           "depth": "max_depth", "requests": "max_requests", "open": "open_report"}


class Console(cmd.Cmd):
    def __init__(self, opts: Options):
        super().__init__()
        self.opts = opts
        self.opts.quiet = False
        self.result = None
        self.reports = []
        self.authorized = set()
        self.doc_header = _("الأوامر (اكتب help <أمر>):", "Commands (type help <command>):")
        self.ruler = "-"

    # ------------------------------------------------------------ helpers
    @property
    def prompt(self):
        host = urllib.parse.urlsplit(self.opts.target).hostname if self.opts.target else ""
        name = term.c("websec", "bold") + (f"({term.c(host, 'red')})" if host else "")
        if os.name != "nt" and term.c("x", "bold") != "x":
            # علامات readline حتى لا تُحسب رموز الألوان ضمن طول السطر
            name = re.sub(r"(\033\[[0-9;]*m)", "\001\\1\002", name)
        return f"{name} > "

    def start(self) -> int:
        term.banner(__version__)
        term.warn(_(*AUTH_WARNING))
        print(_("اكتب help لعرض الأوامر، أو: set target <url> ثم run\n",
                "Type 'help' for commands, or: set target <url> then run\n"), file=sys.stderr)
        while True:
            try:
                self.cmdloop()
                return 0
            except KeyboardInterrupt:
                print("^C", file=sys.stderr)

    def emptyline(self):
        pass

    def default(self, line):
        if line.strip() in ("EOF",):
            return self.do_exit("")
        term.bad(_(f"أمر غير معروف: {line}", f"Unknown command: {line}"))

    def _key(self, name: str) -> str:
        name = name.lower().replace("-", "_")
        return ALIASES.get(name, name)

    # ------------------------------------------------------------ commands
    def do_set(self, arg):
        """set <option> <value>  — تعيين خيار / set an option (see: show options)"""
        parts = arg.split(None, 1)
        if len(parts) < 2:
            return term.bad("set <option> <value>")
        key, value = self._key(parts[0]), parts[1].strip()
        if key not in OPTION_HELP:
            return term.bad(_(f"خيار غير معروف: {parts[0]}", f"Unknown option: {parts[0]}"))
        cur = getattr(self.opts, key)
        try:
            if key == "target":
                value = normalize_target(value)
            elif isinstance(cur, bool):
                value = value.lower() in ("1", "true", "yes", "on", "y", "نعم")
            elif isinstance(cur, int):
                value = int(value)
            elif isinstance(cur, float):
                value = float(value)
            elif isinstance(cur, list):
                value = [v.strip().lower() for v in value.split(",") if v.strip()]
        except (ValueError, ScanError) as e:
            return term.bad(str(e))
        old = cur
        setattr(self.opts, key, value)
        err = validate(self.opts)
        if err:
            setattr(self.opts, key, old)
            return term.bad(err)
        shown = ",".join(value) if isinstance(value, list) else value
        print(f"{key} => {shown}")

    def complete_set(self, text, line, begidx, endidx):
        return [k + " " for k in OPTION_HELP if k.startswith(text.lower())]

    def do_unset(self, arg):
        """unset <option>  — إعادة خيار لقيمته الافتراضية / reset an option"""
        key = self._key(arg.strip())
        if key not in OPTION_HELP:
            return term.bad(_(f"خيار غير معروف: {arg}", f"Unknown option: {arg}"))
        setattr(self.opts, key, getattr(Options(), key))
        print(f"{key} => {getattr(self.opts, key)}")

    def do_show(self, arg):
        """show options | checks | findings | reports  — عرض المعلومات"""
        what = arg.strip().lower() or "options"
        if what == "options":
            print(f"\n  {'Name':<14}{'Current Setting':<34}Description\n  {'----':<14}{'---------------':<34}-----------")
            for k, (ar, en) in OPTION_HELP.items():
                v = getattr(self.opts, k)
                v = ",".join(v) if isinstance(v, list) else str(v)
                print(f"  {k:<14}{v[:32]:<34}{_(ar, en)}")
            print()
        elif what == "checks":
            for name, (ar, en) in CHECKS.items():
                state = term.c("off", "grey") if name in self.opts.skip or (name == "active" and not self.opts.active) \
                    else term.c("on ", "green")
                print(f"  [{state}] {term.c(name.ljust(9), 'cyan')} {_(ar, en)}")
        elif what == "findings":
            if not self.result:
                return term.warn(_("لا توجد نتائج بعد. شغّل run أولاً.", "No results yet. Use 'run' first."))
            for i, f in enumerate(self.result.sorted_findings(), 1):
                print(f"  {i:>2}. {term.sev_label(f.severity)} {title_of(f)}  {term.c('(' + f.id + ')', 'grey')}")
        elif what == "reports":
            for p in self.reports:
                print("  " + p)
        else:
            term.bad("show options | checks | findings | reports")

    def complete_show(self, text, *a):
        return [x for x in ("options", "checks", "findings", "reports") if x.startswith(text)]

    def do_info(self, arg):
        """info <n|id>  — تفاصيل ثغرة وطريقة إصلاحها / finding details and fix"""
        if not self.result:
            return term.warn(_("لا توجد نتائج بعد.", "No results yet."))
        items = self.result.sorted_findings()
        a = arg.strip()
        f = items[int(a) - 1] if a.isdigit() and 0 < int(a) <= len(items) else next((x for x in items if x.id == a), None)
        if not f:
            return term.bad("info <number|id>")
        print(f"\n{term.sev_label(f.severity)} {term.c(f.title, 'bold')}  ({f.id})")
        print(f"  {f.category} | {f.cwe or ''} | {f.owasp or ''}\n")
        print("  " + f.description + "\n")
        for u in f.affected[:5]:
            print("  → " + u)
        for e in f.evidence[:5]:
            print(term.c("  " + e, "grey"))
        print("\n  " + term.c(_("خطوات الإصلاح:", "Remediation:"), "green"))
        for n, s in enumerate(f.remediation, 1):
            print(f"   {n}. {s}")
        for label, code in f.snippets.items():
            print(term.c(f"\n   # {label}", "cyan"))
            print("   " + code.replace("\n", "\n   "))
        print()

    def do_run(self, arg):
        """run  — بدء الفحص / start the scan (alias: scan, exploit)"""
        if arg.strip():
            self.do_set("target " + arg.strip())
        if not self.opts.target:
            return term.bad(_("حدد الهدف أولاً: set target <url>", "Set a target first: set target <url>"))
        if self.opts.target not in self.authorized:
            if not ask_authorization(self.opts.target):
                return term.bad(_("أُلغي: لم يتم تأكيد التصريح.", "Aborted: authorization not confirmed."))
            self.authorized.add(self.opts.target)
        before = set(os.listdir(self.opts.output)) if os.path.isdir(self.opts.output) else set()
        try:
            self.result = run_scan(self.opts)
        except KeyboardInterrupt:
            print(file=sys.stderr)
            return term.bad(_("أُلغي الفحص.", "Scan interrupted."))
        if self.result:
            after = set(os.listdir(self.opts.output))
            self.reports = [os.path.abspath(os.path.join(self.opts.output, p)) for p in sorted(after - before)]
            print(file=sys.stderr)
            term.info(_("استخدم: show findings ثم info <رقم> لعرض طريقة الإصلاح، أو open لفتح التقرير",
                        "Next: 'show findings', 'info <n>' for the fix, or 'open' to view the report"))

    do_scan = do_run
    do_exploit = do_run

    def do_open(self, arg):
        """open  — فتح آخر تقرير HTML في المتصفح / open the last HTML report"""
        html = [p for p in self.reports if p.endswith(".html")]
        if not html:
            return term.warn(_("لا يوجد تقرير بعد.", "No report yet."))
        webbrowser.open("file://" + html[-1])
        term.good(html[-1])

    def do_banner(self, arg):
        """banner  — عرض الشعار"""
        term.banner(__version__)

    def do_clear(self, arg):
        """clear  — مسح الشاشة / clear screen"""
        os.system("cls" if os.name == "nt" else "clear")  # noqa: S605

    def do_lang(self, arg):
        """lang ar|en  — لغة الطرفية / console language"""
        if arg.strip() in ("ar", "en"):
            term.set_lang(arg.strip())
        print(term.lang())

    def do_exit(self, arg):
        """exit  — خروج / quit"""
        return True

    do_quit = do_exit
    do_EOF = do_exit

    def do_help(self, arg):
        if arg:
            return super().do_help(arg)
        rows = [
            ("set <opt> <val>", "تعيين خيار (target, active, max_pages…)", "Set an option (target, active, max_pages…)"),
            ("unset <opt>", "إعادة خيار للافتراضي", "Reset an option"),
            ("show options", "عرض الخيارات الحالية", "Show current options"),
            ("show checks", "عرض وحدات الفحص", "Show check modules"),
            ("run [url]", "بدء الفحص (أو scan)", "Start the scan (alias: scan)"),
            ("show findings", "عرض الثغرات المكتشفة", "List findings"),
            ("info <n>", "تفاصيل ثغرة وطريقة إصلاحها", "Finding details and remediation"),
            ("open", "فتح تقرير HTML", "Open HTML report"),
            ("lang ar|en", "لغة الطرفية", "Console language"),
            ("clear / banner", "مسح الشاشة / الشعار", "Clear screen / banner"),
            ("exit", "خروج", "Quit"),
        ]
        print()
        for c, ar, en in rows:
            print(f"  {term.c(c.ljust(18), 'cyan')} {_(ar, en)}")
        print()
