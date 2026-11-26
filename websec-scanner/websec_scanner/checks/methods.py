"""فحص طرق HTTP المسموح بها."""

from __future__ import annotations

from ..kb import make

NAME = "methods"
TITLE = "طرق HTTP"

DANGEROUS = {"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"}


def run(ctx):
    url = ctx.final_url
    evidence = []
    r = ctx.client.request(url, "OPTIONS", follow_redirects=False, max_body=2048)
    if r.ok and 200 <= r.status < 300:
        allow = {m.strip().upper() for m in r.header("Allow").split(",") if m.strip()}
        bad = sorted(allow & DANGEROUS)
        if bad:
            evidence.append(f"Allow: {r.header('Allow')}")
    t = ctx.client.request(url, "TRACE", follow_redirects=False, max_body=8192,
                           headers={"X-WebSec-Trace": "probe"})
    if t.ok and t.status == 200 and b"X-WebSec-Trace" in t.body:
        evidence.append("طلب TRACE أعاد محتوى الطلب كاملاً (Cross-Site Tracing ممكن)")
    if evidence:
        f = make("dangerous-methods", url)
        for e in evidence:
            f.add(evidence=e)
        return [f]
    return []
