"""فحص إعدادات CORS بإرسال ترويسة Origin من نطاق وهمي."""

from __future__ import annotations

from ..kb import make

NAME = "cors"
TITLE = "مشاركة الموارد عبر النطاقات (CORS)"

PROBE_ORIGIN = "https://websec-scanner-probe.invalid"


def run(ctx):
    out = []
    url = ctx.final_url
    r = ctx.client.get(url, headers={"Origin": PROBE_ORIGIN}, max_body=4096)
    if r.ok:
        acao = r.header("Access-Control-Allow-Origin").strip()
        creds = r.header("Access-Control-Allow-Credentials").strip().lower() == "true"
        if acao == PROBE_ORIGIN:
            fid = "cors-reflect-credentials" if creds else "cors-reflect"
            out.append(make(fid, url, f"Origin: {PROBE_ORIGIN} → Access-Control-Allow-Origin: {acao}; "
                                      f"Allow-Credentials: {str(creds).lower()}"))
            return out
    r = ctx.client.get(url, headers={"Origin": "null"}, max_body=4096)
    if r.ok and r.header("Access-Control-Allow-Origin").strip() == "null":
        out.append(make("cors-null-origin", url, "Origin: null → Access-Control-Allow-Origin: null"))
    return out
