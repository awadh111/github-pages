"""تحليل محتوى الصفحات المزحوفة: محتوى مختلط، النماذج، المكتبات القديمة، رسائل الأخطاء، التعليقات..."""

from __future__ import annotations

import re
import urllib.parse

from ..crawler import same_site
from ..http import RequestBudgetExceeded
from ..kb import make

NAME = "content"
TITLE = "محتوى الصفحات والمكونات"

CSRF_NAMES = re.compile(r"(csrf|xsrf|token|nonce|authenticity|__requestverification|_wpnonce|formkey|form_key)", re.I)

ERROR_PATTERNS = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python Traceback"),
    (re.compile(r"Werkzeug Debugger|The debugger caught an exception"), "Werkzeug/Flask debugger"),
    (re.compile(r"Django Version:|You're seeing this error because you have <code>DEBUG = True"), "Django DEBUG"),
    (re.compile(r"Whoops, looks like something went wrong|Illuminate\\\\"), "Laravel debug"),
    (re.compile(r"<b>(Fatal error|Warning|Parse error|Notice)</b>:\s"), "PHP error"),
    (re.compile(r"at (java|javax|org\.springframework|org\.apache)\.[\w.$]+\("), "Java stack trace"),
    (re.compile(r"Server Error in '/' Application|ASP\.NET is configured to show verbose"), "ASP.NET error"),
    (re.compile(r"System\.\w+Exception:"), ".NET exception"),
    (re.compile(r"You have an error in your SQL syntax|SQLSTATE\[\w+\]|ORA-\d{5}|PG::\w+Error|"
                r"Unclosed quotation mark after the character string|SQLite3?::|sqlite3\.OperationalError|"
                r"Microsoft OLE DB Provider for SQL Server|mysqli?_sql_exception|Warning: mysql_"), "SQL error"),
    (re.compile(r"node_modules/[\w@/.-]+\.js:\d+:\d+"), "Node.js stack trace"),
]

COMMENT_RE = re.compile(r"(password|passwd|pwd\s*[:=]|secret|api[_-]?key|access[_-]?token|private[_ -]?key|"
                        r"BEGIN (RSA|EC|OPENSSH) PRIVATE|credentials|db_(user|pass|host)|connection ?string|"
                        r"TODO[^\n]{0,40}(security|auth|password|hack))", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
EMAIL_IGNORE = re.compile(r"(@example\.|@\dx\.|\.(png|jpg|jpeg|gif|svg|webp)$|sentry|wixpress|@domain\.)", re.I)

# (اسم المكتبة، أنماط استخراج الإصدار من الرابط، أنماط من محتوى الملف، دالة الحكم، تفاصيل الثغرة)
def _v(s):
    return tuple(int(x) for x in s.split("."))


LIBS = [
    ("jQuery UI", [r"jquery[.-]?ui[/@.-]v?(\d+\.\d+\.\d+)", r"jqueryui/(\d+\.\d+\.\d+)/"], [r"jQuery UI - v(\d+\.\d+\.\d+)"],
     lambda v: v < (1, 13, 2), "CVE-2021-41182/41183/41184, CVE-2022-31160 (XSS) — حدّث إلى 1.13.2+"),
    ("jQuery", [r"jquery[.-](\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js", r"jquery/(\d+\.\d+\.\d+)/", r"jquery@(\d+\.\d+\.\d+)"],
     [r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"],
     lambda v: v < (3, 5, 0), "CVE-2020-11022 / CVE-2020-11023 / CVE-2019-11358 (XSS, Prototype Pollution) — حدّث إلى 3.5.0+"),
    ("Bootstrap", [r"bootstrap[/@-](\d+\.\d+\.\d+)", r"twitter-bootstrap/(\d+\.\d+\.\d+)/"], [r"Bootstrap v(\d+\.\d+\.\d+)"],
     lambda v: v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1), "CVE-2019-8331 / CVE-2018-14042 (XSS) — حدّث إلى 3.4.1+ أو 4.3.1+ أو 5.x"),
    ("AngularJS", [r"angular(?:js)?[/@.-](1\.\d+\.\d+)", r"angular\.js/(1\.\d+\.\d+)/"], [r"AngularJS v(1\.\d+\.\d+)"],
     lambda v: True, "AngularJS 1.x انتهى دعمه (EOL) منذ 2022 وله ثغرات XSS/ReDoS غير مُصلحة — خطط للانتقال إلى إطار مدعوم"),
    ("Lodash", [r"lodash[/@.-](\d+\.\d+\.\d+)"], [r"var VERSION = '(\d+\.\d+\.\d+)'"],
     lambda v: v < (4, 17, 21), "CVE-2021-23337 / CVE-2020-8203 (Command Injection, Prototype Pollution) — حدّث إلى 4.17.21+"),
    ("Moment.js", [r"moment[/@.-](\d+\.\d+\.\d+)"], [r"//! version : (\d+\.\d+\.\d+)"],
     lambda v: v < (2, 29, 4), "CVE-2022-31129 / CVE-2022-24785 (ReDoS, Path Traversal) — حدّث إلى 2.29.4+"),
    ("Handlebars", [r"handlebars[/@.-]v?(\d+\.\d+\.\d+)"], [r"handlebars v(\d+\.\d+\.\d+)"],
     lambda v: v < (4, 7, 7), "CVE-2021-23369 / CVE-2021-23383 (RCE, Prototype Pollution) — حدّث إلى 4.7.7+"),
    ("Vue.js 2", [r"vue[/@](2\.\d+\.\d+)"], [r"Vue\.js v(2\.\d+\.\d+)"],
     lambda v: True, "Vue 2 انتهى دعمه (EOL) في 31/12/2023 — انتقل إلى Vue 3"),
]


def _detect_libs(src: str, banner: str = ""):
    hits = []
    for name, url_pats, banner_pats, is_vuln, info in LIBS:
        version = None
        for p in url_pats:
            m = re.search(p, src, re.I)
            if m:
                version = m.group(1)
                break
        if not version and banner:
            for p in banner_pats:
                m = re.search(p, banner)
                if m:
                    version = m.group(1)
                    break
        if version:
            try:
                if is_vuln(_v(version)):
                    hits.append((name, version, info))
            except ValueError:
                pass
            break  # مكتبة واحدة لكل ملف
    return hits


def run(ctx):
    found = {}

    def add(fid, url=None, evidence=None):
        f = found.get(fid)
        if f is None:
            found[fid] = make(fid, url, evidence)
        else:
            f.add(url, evidence)

    host = ctx.host
    emails = set()
    scripts_seen = set()
    dirs_to_check = set()

    for page in ctx.pages:
        url, p, html = page.url, page.parsed, page.response.text
        page_https = url.startswith("https://")

        # محتوى مختلط
        if page_https:
            for res in p.resources:
                if res["url"].startswith("http://"):
                    add("mixed-content", url, f"<{res['tag']}> {res['url']}")

        # النماذج
        for form in p.forms:
            has_password = any(i["type"] == "password" for i in form.inputs)
            if has_password and (form.action.startswith("http://") or not page_https):
                add("insecure-form-action", url, f"form action={form.action} (يحتوي حقل كلمة مرور)")
            if form.method == "post" and same_site(form.action, host):
                hidden_names = [i["name"] for i in form.inputs if i["type"] == "hidden"]
                if not any(CSRF_NAMES.search(n or "") for n in hidden_names):
                    fields = ", ".join(i["name"] for i in form.inputs if i["name"])[:120]
                    add("form-no-csrf", url, f"POST {form.action} — الحقول: {fields or '—'}")
            for i in form.inputs:
                if i["type"] == "password" and not i["autocomplete"]:
                    add("password-autocomplete", url, f"حقل كلمة المرور «{i['name'] or '—'}»")

        # السكربتات: SRI والمكتبات القديمة
        for s in p.scripts:
            src = s["src"]
            external = not same_site(src, host)
            if external and not s.get("integrity") and src.startswith(("http://", "https://")):
                add("missing-sri", url, f"{'<link>' if s.get('kind') == 'css' else '<script>'} {src}")
            if s.get("kind") != "css" and src not in scripts_seen:
                scripts_seen.add(src)
                for name, ver, info in _detect_libs(src):
                    add("vulnerable-js-library", url, f"{name} {ver} — {info} ({src})")
            if not external:
                path = urllib.parse.urlsplit(src).path
                if path.count("/") >= 2:
                    dirs_to_check.add(path.rsplit("/", 1)[0] + "/")

        # أخطاء مكشوفة
        for rx, label in ERROR_PATTERNS:
            m = rx.search(html)
            if m:
                add("error-disclosure", url, f"{label}: …{html[max(0, m.start() - 40):m.end() + 60].strip()}…")

        # عرض محتويات المجلد
        if re.search(r"<title>\s*(Index of /|Directory listing for /)", html, re.I):
            add("directory-listing", url, f"العنوان: {p.title[:80]}")

        # التعليقات الحساسة
        for c in p.comments:
            if COMMENT_RE.search(c) and not c.lstrip().startswith(("[if", "<![endif")):
                add("sensitive-comments", url, "<!-- " + c[:160].replace("\n", " ") + " -->")

        # البريد الإلكتروني
        for e in EMAIL_RE.findall(re.sub(r"<script.*?</script>", "", html, flags=re.S | re.I)):
            if not EMAIL_IGNORE.search(e):
                emails.add(e.lower())

    # فحص إصدارات المكتبات من محتوى الملفات المحلية (أول 8 سكربتات)
    try:
        local = [s for s in scripts_seen if same_site(s, host)][:8]
        for src in local:
            if _detect_libs(src):
                continue
            r = ctx.client.get(src, max_body=4096)
            if r.ok and r.status == 200:
                for name, ver, info in _detect_libs("", r.text):
                    add("vulnerable-js-library", src, f"{name} {ver} — {info} ({src})")
        # فحص عرض المجلدات لمجلدات الموارد
        for d in sorted(dirs_to_check)[:6]:
            r = ctx.client.get(ctx.url(d), max_body=65536)
            if r.ok and r.status == 200 and re.search(r"<title>\s*(Index of /|Directory listing for /)", r.text, re.I):
                add("directory-listing", ctx.url(d), f"{d} يعرض قائمة الملفات")
        # صفحة الخطأ 404
        r = ctx.client.get(ctx.url("/websec-nonexistent-%27page"), max_body=262144)
        if r.ok:
            for rx, label in ERROR_PATTERNS:
                m = rx.search(r.text)
                if m:
                    add("error-disclosure", r.url, f"صفحة الخطأ ({r.status}) — {label}")
    except RequestBudgetExceeded as e:
        ctx.notes.append(str(e))

    if emails:
        add("email-disclosure", ctx.final_url, "، ".join(sorted(emails)[:10]))
    return list(found.values())
