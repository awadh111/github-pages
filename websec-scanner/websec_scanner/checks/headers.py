"""فحص ترويسات الأمان وكشف المعلومات في الترويسات."""

from __future__ import annotations

import re

from ..kb import make

NAME = "headers"
TITLE = "ترويسات الأمان"

VERSION_RE = re.compile(r"\d+(\.\d+)+")


def run(ctx):
    r = ctx.base
    url = ctx.final_url
    out = []
    h = lambda n: r.header(n).strip()  # noqa: E731

    if ctx.is_https:
        hsts = h("Strict-Transport-Security")
        if not hsts:
            out.append(make("missing-hsts", url))
        else:
            m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                out.append(make("hsts-weak", url, f"Strict-Transport-Security: {hsts}"))

    csp = h("Content-Security-Policy")
    if not csp:
        ro = h("Content-Security-Policy-Report-Only")
        out.append(make("missing-csp", url, f"CSP في وضع Report-Only فقط: {ro[:200]}" if ro else None))
    else:
        weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
        if re.search(r"(script-src|default-src)[^;]*\s\*(\s|;|$)", csp):
            weak.append("*")
        if weak and "'strict-dynamic'" not in csp and "nonce-" not in csp:
            out.append(make("csp-unsafe", url, f"توجيهات ضعيفة: {', '.join(weak)} — CSP: {csp[:300]}"))

    if not h("X-Frame-Options") and "frame-ancestors" not in csp.lower():
        out.append(make("missing-clickjacking", url))
    if h("X-Content-Type-Options").lower() != "nosniff":
        out.append(make("missing-xcto", url))
    if not h("Referrer-Policy"):
        out.append(make("missing-referrer-policy", url))
    if not h("Permissions-Policy") and not h("Feature-Policy"):
        out.append(make("missing-permissions-policy", url))

    server = h("Server")
    if server and VERSION_RE.search(server):
        out.append(make("server-version-disclosure", url, f"Server: {server}"))
    for name in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"):
        if h(name):
            f = next((x for x in out if x.id == "x-powered-by-disclosure"), None)
            if f:
                f.add(evidence=f"{name}: {h(name)}")
            else:
                out.append(make("x-powered-by-disclosure", url, f"{name}: {h(name)}"))
    return out
