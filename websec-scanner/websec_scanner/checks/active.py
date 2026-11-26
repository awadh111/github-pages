"""فحوص نشطة خفيفة (تُفعّل فقط بالخيار --active):
- انعكاس مدخلات غير مرمّزة (مؤشر XSS) باستخدام وسم <b> غير ضار.
- رسائل أخطاء SQL عند إضافة علامة اقتباس.
تُرسل طلبات GET فقط على معاملات موجودة مسبقاً، ولا تُرسل النماذج من نوع POST إطلاقاً.
"""

from __future__ import annotations

import secrets
import urllib.parse

from ..crawler import same_site
from ..http import RequestBudgetExceeded
from ..kb import make
from .content import ERROR_PATTERNS

NAME = "active"
TITLE = "فحوص الحقن النشطة الخفيفة"

MAX_TARGETS = 12
MAX_PARAMS = 4
SQL_PATTERNS = [rx for rx, label in ERROR_PATTERNS if label == "SQL error"]


def _targets(ctx):
    targets = {}
    candidates = []
    for page in ctx.pages:
        candidates.append(page.url)
        candidates.extend(page.parsed.links)
        for form in page.parsed.forms:
            if form.method == "get":
                params = {i["name"]: i["value"] or "1" for i in form.inputs
                          if i["name"] and i["type"] not in ("submit", "button", "image", "file", "password")}
                if params:
                    action = form.action.split("?")[0]
                    candidates.append(action + "?" + urllib.parse.urlencode(params))
    for u in candidates:
        parts = urllib.parse.urlsplit(u)
        if not parts.query or not same_site(u, ctx.host):
            continue
        key = (parts.path, tuple(sorted(k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True))))
        if key not in targets:
            targets[key] = u
    return list(targets.values())[:MAX_TARGETS]


def _with_param(url, name, value):
    parts = urllib.parse.urlsplit(url)
    q = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    q = [(k, value if k == name else v) for k, v in q]
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(q)))


def run(ctx):
    if not ctx.active:
        return []
    found = {}
    try:
        for url in _targets(ctx):
            params = urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query, keep_blank_values=True)[:MAX_PARAMS]
            baseline = ctx.client.get(url, max_body=524288)
            base_text = baseline.text if baseline.ok else ""
            for name, value in params:
                token = "wsx" + secrets.token_hex(4)
                probe = f'{value}"><b>{token}</b>'
                r = ctx.client.get(_with_param(url, name, probe), max_body=524288)
                if r.ok and f"<b>{token}</b>" in r.text and r.is_html:
                    f = found.setdefault("reflected-xss", make("reflected-xss"))
                    f.add(url, f"المعامل «{name}»: القيمة {probe!r} ظهرت دون ترميز في الاستجابة")

                r = ctx.client.get(_with_param(url, name, value + "'"), max_body=524288)
                if r.ok:
                    for rx in SQL_PATTERNS:
                        m = rx.search(r.text)
                        if m and not rx.search(base_text):
                            f = found.setdefault("sqli-error", make("sqli-error"))
                            f.add(url, f"المعامل «{name}» + ' ← {m.group(0)[:120]}")
                            break
    except RequestBudgetExceeded as e:
        ctx.notes.append(str(e))
    return list(found.values())
