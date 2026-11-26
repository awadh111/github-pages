"""فحص خصائص ملفات تعريف الارتباط (Secure / HttpOnly / SameSite)."""

from __future__ import annotations

from ..kb import make

NAME = "cookies"
TITLE = "ملفات تعريف الارتباط"

SENSITIVE_HINTS = ("sess", "auth", "token", "login", "jwt", "sid", "remember", "user", "csrf", "xsrf")


def parse_set_cookie(header: str):
    parts = [p.strip() for p in header.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and "=" in parts[0] else parts[0]
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


def run(ctx):
    responses = [ctx.base] + [p.response for p in ctx.pages]
    found = {}
    for resp in responses:
        for sc in resp.header_all("Set-Cookie"):
            name, attrs = parse_set_cookie(sc)
            if name and name not in found:
                found[name] = (attrs, resp.url)

    issues = {"cookie-no-secure": [], "cookie-no-httponly": [], "cookie-no-samesite": []}
    for name, (attrs, url) in found.items():
        if ctx.is_https and "secure" not in attrs:
            issues["cookie-no-secure"].append((name, url))
        # ملفات الواجهة مثل XSRF-TOKEN تُقرأ عمداً من JavaScript
        js_readable_ok = name.upper() in ("XSRF-TOKEN", "CSRFTOKEN", "CSRF_TOKEN")
        if "httponly" not in attrs and not js_readable_ok and any(s in name.lower() for s in SENSITIVE_HINTS):
            issues["cookie-no-httponly"].append((name, url))
        if "samesite" not in attrs:
            issues["cookie-no-samesite"].append((name, url))

    out = []
    for fid, items in issues.items():
        if not items:
            continue
        f = make(fid)
        for name, url in items:
            f.add(url, f"Cookie: {name}")
        out.append(f)
    return out
