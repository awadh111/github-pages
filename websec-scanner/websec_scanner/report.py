"""توليد التقارير: HTML (عربي، RTL، مستقل بذاته)، Markdown، و JSON."""

from __future__ import annotations

import html
import json
import urllib.parse
from collections import Counter
from typing import Dict

from . import __version__
from .models import SEVERITIES, SEVERITY_AR, ScanResult

E = html.escape

GRADE_TEXT = {
    "A": "ممتاز — وضع أمني جيد مع ملاحظات بسيطة",
    "B": "جيد — توجد تحسينات مستحسنة",
    "C": "مقبول — توجد ثغرات يجب معالجتها",
    "D": "ضعيف — ثغرات مهمة تحتاج إلى إصلاح عاجل",
    "F": "حرج — توجد ثغرات خطيرة تتطلب تدخلاً فورياً",
}


def executive_summary(r: ScanResult) -> str:
    c = r.counts()
    total = len(r.findings)
    if total == 0:
        return (f"تم فحص {len(r.pages_scanned)} صفحة باستخدام {r.requests_made} طلباً، ولم تُكتشف أي ثغرات "
                "ضمن نطاق الفحوص الآلية. يُنصح مع ذلك بإجراء اختبار اختراق يدوي دوري.")
    parts = [f"{c[s]} {SEVERITY_AR[s]}" for s in SEVERITIES if c[s]]
    urgent = c["critical"] + c["high"]
    text = (f"تم فحص {len(r.pages_scanned)} صفحة باستخدام {r.requests_made} طلباً، واكتُشفت {total} ملاحظة أمنية "
            f"({'، '.join(parts)}). الدرجة الأمنية {r.score()}/100 بتقدير {r.grade()}. ")
    if urgent:
        text += (f"توجد {urgent} ثغرة حرجة/عالية الخطورة يجب إصلاحها أولاً وفق المهل الموضّحة في خطة الإصلاح، "
                 "لأنها قد تؤدي إلى تسريب بيانات أو اختراق الحسابات.")
    else:
        text += "لا توجد ثغرات حرجة أو عالية؛ معظم الملاحظات تتعلق بتقوية الإعدادات (Hardening) ويمكن إصلاحها بسرعة."
    return text


def to_json(r: ScanResult) -> str:
    d = r.to_dict()
    d["generator"] = f"WebSec Scanner {__version__}"
    d["executive_summary"] = executive_summary(r)
    return json.dumps(d, ensure_ascii=False, indent=2)


# --------------------------------------------------------------------------- Markdown
def to_markdown(r: ScanResult) -> str:
    c = r.counts()
    L = [
        f"# تقرير الفحص الأمني — {r.target}",
        "",
        f"- **التاريخ:** {r.started_at}",
        f"- **الدرجة:** {r.score()}/100 — **التقدير: {r.grade()}** ({GRADE_TEXT[r.grade()]})",
        f"- **الصفحات المفحوصة:** {len(r.pages_scanned)} — **عدد الطلبات:** {r.requests_made} — "
        f"**المدة:** {r.duration_s:.1f} ث — **الفحص النشط:** {'مفعّل' if r.active_mode else 'غير مفعّل'}",
        "",
        "## الملخص التنفيذي",
        "",
        executive_summary(r),
        "",
        "| الخطورة | العدد |",
        "|---|---|",
    ]
    L += [f"| {SEVERITY_AR[s]} | {c[s]} |" for s in SEVERITIES]
    L += ["", "## خطة الإصلاح ذات الأولوية", "", "| # | الثغرة | الخطورة | الجهد | المهلة المقترحة | تم |", "|---|---|---|---|---|---|"]
    for i, f in enumerate(r.sorted_findings(), 1):
        L.append(f"| {i} | {f.title} | {f.severity_ar} | {f.effort} | {f.sla} | ☐ |")
    L += ["", "## تفاصيل الثغرات وطرق الإصلاح", ""]
    for i, f in enumerate(r.sorted_findings(), 1):
        meta = [f"**الخطورة:** {f.severity_ar}", f"**الفئة:** {f.category}", f"**الثقة:** {f.confidence}"]
        if f.cwe:
            meta.append(f"**{f.cwe}**")
        if f.owasp:
            meta.append(f"**OWASP:** {f.owasp}")
        L += [f"### {i}. {f.title}", "", " — ".join(meta), "", f.description, ""]
        if f.affected:
            L += ["**المواقع المتأثرة:**", ""] + [f"- `{u}`" for u in f.affected] + [""]
        if f.evidence:
            L += ["**الدليل:**", "", "```text"] + f.evidence + ["```", ""]
        L += ["**خطوات الإصلاح:**", ""] + [f"{n}. {s}" for n, s in enumerate(f.remediation, 1)] + [""]
        for label, code in f.snippets.items():
            L += [f"_{label}:_", "", "```", code, "```", ""]
        if f.references:
            L += ["**مراجع:** " + " · ".join(f"<{u}>" for u in f.references), ""]
    if r.notes:
        L += ["## ملاحظات الفحص", ""] + [f"- {n}" for n in r.notes] + [""]
    L += ["## الصفحات المفحوصة", ""] + [f"- {u}" for u in r.pages_scanned] + [""]
    L += ["---", f"_أُنشئ بواسطة WebSec Scanner {__version__}. الفحص الآلي لا يغني عن اختبار الاختراق اليدوي._"]
    return "\n".join(L)


# --------------------------------------------------------------------------- HTML
CSS = r"""
:root{--bg:#f6f7fb;--card:#fff;--ink:#1b1f2a;--muted:#5d6577;--line:#e3e6ee;--code:#0f172a;--code-ink:#e2e8f0;
--critical:#7f1d1d;--critical-bg:#fde2e2;--high:#b42318;--high-bg:#fee4e2;--medium:#b54708;--medium-bg:#fef0c7;
--low:#175cd3;--low-bg:#d1e9ff;--info:#475467;--info-bg:#eaecf0;--accent:#3538cd;--ok:#067647}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0d1117;--card:#161b22;--ink:#e6edf3;--muted:#9aa4b2;
--line:#2a313c;--code:#0b0f14;--critical-bg:#4c1414;--critical:#fecaca;--high-bg:#4a1d18;--high:#fda29b;--medium-bg:#4a3414;
--medium:#fec84b;--low-bg:#102a56;--low:#84caff;--info-bg:#262c36;--info:#cdd5df;--accent:#a4bcfd;--ok:#75e0a7}}
:root[data-theme=dark]{--bg:#0d1117;--card:#161b22;--ink:#e6edf3;--muted:#9aa4b2;--line:#2a313c;--code:#0b0f14;
--critical-bg:#4c1414;--critical:#fecaca;--high-bg:#4a1d18;--high:#fda29b;--medium-bg:#4a3414;--medium:#fec84b;
--low-bg:#102a56;--low:#84caff;--info-bg:#262c36;--info:#cdd5df;--accent:#a4bcfd;--ok:#75e0a7}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.75 "IBM Plex Sans Arabic","Segoe UI",Tahoma,"Noto Naskh Arabic",system-ui,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:24px 16px 64px}
header.top{display:flex;gap:24px;align-items:center;justify-content:space-between;flex-wrap:wrap;
background:var(--card);border:1px solid var(--line);border-radius:16px;padding:24px}
h1{margin:0 0 4px;font-size:26px}h2{font-size:20px;margin:36px 0 12px}h3{margin:0;font-size:17px}
.muted{color:var(--muted)}.target{direction:ltr;unicode-bidi:embed;font-family:ui-monospace,Consolas,monospace;font-size:14px}
.grade{display:flex;align-items:center;gap:14px}
.grade-badge{width:84px;height:84px;border-radius:50%;display:grid;place-items:center;font-size:40px;font-weight:800;color:#fff}
.g-A{background:#067647}.g-B{background:#4e8a0e}.g-C{background:#b54708}.g-D{background:#c4320a}.g-F{background:#b42318}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-top:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.card .n{font-size:30px;font-weight:800;line-height:1.1}
.sev{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12.5px;font-weight:700;white-space:nowrap}
.s-critical{background:var(--critical-bg);color:var(--critical)}.s-high{background:var(--high-bg);color:var(--high)}
.s-medium{background:var(--medium-bg);color:var(--medium)}.s-low{background:var(--low-bg);color:var(--low)}
.s-info{background:var(--info-bg);color:var(--info)}
.c-critical .n{color:var(--critical)}.c-high .n{color:var(--high)}.c-medium .n{color:var(--medium)}.c-low .n{color:var(--low)}.c-info .n{color:var(--info)}
.panel{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px}
.bar{display:flex;height:12px;border-radius:999px;overflow:hidden;background:var(--line);margin-top:10px}
.bar span{display:block}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:12px;overflow:hidden}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:start;vertical-align:top}
th{background:var(--bg);font-size:13px;color:var(--muted)}
tr:last-child td{border-bottom:0}
.table-scroll{overflow-x:auto}
details.finding{background:var(--card);border:1px solid var(--line);border-inline-start:5px solid var(--line);border-radius:12px;margin:12px 0}
details.finding[data-sev=critical]{border-inline-start-color:var(--critical)}details.finding[data-sev=high]{border-inline-start-color:var(--high)}
details.finding[data-sev=medium]{border-inline-start-color:var(--medium)}details.finding[data-sev=low]{border-inline-start-color:var(--low)}
details.finding[data-sev=info]{border-inline-start-color:var(--info)}
details.finding>summary{list-style:none;cursor:pointer;padding:14px 18px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
details.finding>summary::-webkit-details-marker{display:none}
.body{padding:0 18px 18px}
.meta{display:flex;flex-wrap:wrap;gap:6px 14px;font-size:13px;color:var(--muted);margin-bottom:8px}
.meta a{color:var(--accent)}
h4{margin:16px 0 6px;font-size:14.5px}
ol.steps{margin:0;padding-inline-start:22px}ol.steps li{margin:4px 0}
ul.urls{margin:0;padding-inline-start:20px;direction:ltr;text-align:left;font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
pre{direction:ltr;text-align:left;background:var(--code);color:var(--code-ink);padding:12px 14px;border-radius:10px;
overflow-x:auto;font:13px/1.55 ui-monospace,Consolas,"Courier New",monospace;margin:6px 0;white-space:pre-wrap;word-break:break-word}
.snip{position:relative}.snip{padding-top:4px}.snip .lbl{display:block;min-height:24px;font-size:12.5px;color:var(--muted);font-weight:600}
.copy{position:absolute;top:0;left:0;font:12px inherit;border:0;border-radius:6px;padding:3px 8px;background:#334155;color:#fff;cursor:pointer}
.refs a{color:var(--accent);word-break:break-all;font-size:13px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin:12px 0}
.toolbar button{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:6px 12px;cursor:pointer;font:inherit;font-size:13px}
.toolbar button.on{background:var(--accent);color:#fff;border-color:var(--accent)}
.note{font-size:13.5px;color:var(--muted)}
footer{margin-top:40px;font-size:13px;color:var(--muted);text-align:center}
@media print{.toolbar,.copy{display:none}details.finding{break-inside:avoid}body{background:#fff}}
@media (max-width:600px){h1{font-size:21px}.grade-badge{width:64px;height:64px;font-size:30px}}
"""

JS = r"""
document.querySelectorAll('.copy').forEach(b=>b.addEventListener('click',()=>{
  const t=b.nextElementSibling.innerText;navigator.clipboard&&navigator.clipboard.writeText(t).then(()=>{b.textContent='تم النسخ ✓';setTimeout(()=>b.textContent='نسخ',1500)});}));
const btns=document.querySelectorAll('.toolbar [data-f]');
btns.forEach(b=>b.addEventListener('click',()=>{btns.forEach(x=>x.classList.remove('on'));b.classList.add('on');
  const f=b.dataset.f;document.querySelectorAll('details.finding').forEach(d=>{d.style.display=(f==='all'||d.dataset.sev===f)?'':'none'});}));
document.getElementById('expand').addEventListener('click',()=>document.querySelectorAll('details.finding').forEach(d=>d.open=true));
document.getElementById('collapse').addEventListener('click',()=>document.querySelectorAll('details.finding').forEach(d=>d.open=false));
document.querySelectorAll('input.done').forEach(cb=>{const k='websec:'+location.pathname+':'+cb.dataset.id;
  try{cb.checked=localStorage.getItem(k)==='1'}catch(e){}
  cb.addEventListener('change',()=>{try{localStorage.setItem(k,cb.checked?'1':'0')}catch(e){}});});
"""

BAR_COLORS = {"critical": "#7f1d1d", "high": "#d92d20", "medium": "#f79009", "low": "#2e90fa", "info": "#98a2b3"}


def _cwe_link(cwe: str) -> str:
    num = cwe.split("-")[-1]
    return f'<a href="https://cwe.mitre.org/data/definitions/{E(num)}.html" target="_blank" rel="noopener">{E(cwe)}</a>'


def _link(u: str) -> str:
    safe = u if urllib.parse.urlsplit(u).scheme in ("http", "https") else "#"
    return f'<a href="{E(safe)}" target="_blank" rel="noopener noreferrer">{E(u)}</a>'


def to_html(r: ScanResult) -> str:
    c = r.counts()
    total = max(1, len(r.findings))
    findings = r.sorted_findings()
    grade = r.grade()
    host = urllib.parse.urlsplit(r.target).hostname or r.target

    cards = "".join(
        f'<div class="card c-{s}"><div class="n">{c[s]}</div><div class="muted">{SEVERITY_AR[s]}</div></div>'
        for s in SEVERITIES)
    bar = "".join(
        f'<span style="width:{c[s] / total * 100:.2f}%;background:{BAR_COLORS[s]}" title="{SEVERITY_AR[s]}: {c[s]}"></span>'
        for s in SEVERITIES if c[s])

    cats = Counter(f.category for f in findings)
    cat_rows = "".join(f"<tr><td>{E(k)}</td><td>{v}</td></tr>" for k, v in cats.most_common())

    plan_rows = "".join(
        f'<tr><td>{i}</td><td><a href="#f-{E(f.id)}">{E(f.title)}</a></td>'
        f'<td><span class="sev s-{f.severity}">{f.severity_ar}</span></td><td>{E(f.effort)}</td>'
        f'<td>{E(f.sla)}</td><td><input type="checkbox" class="done" data-id="{E(f.id)}" aria-label="تم الإصلاح"></td></tr>'
        for i, f in enumerate(findings, 1))

    blocks = []
    for i, f in enumerate(findings, 1):
        meta = [f"<span>الفئة: {E(f.category)}</span>", f"<span>الثقة: {E(f.confidence)}</span>",
                f"<span>جهد الإصلاح: {E(f.effort)}</span>", f"<span>المهلة: {E(f.sla)}</span>"]
        if f.cwe:
            meta.append(f"<span>{_cwe_link(f.cwe)}</span>")
        if f.owasp:
            meta.append(f"<span>OWASP {E(f.owasp)}</span>")
        parts = [f'<div class="meta">{"".join(meta)}</div>', f"<p>{E(f.description)}</p>"]
        if f.affected:
            parts.append("<h4>المواقع المتأثرة</h4><ul class=\"urls\">" +
                         "".join(f"<li>{E(u)}</li>" for u in f.affected) + "</ul>")
        if f.evidence:
            parts.append("<h4>الدليل</h4><pre>" + E("\n".join(f.evidence)) + "</pre>")
        parts.append("<h4>🛠️ خطوات الإصلاح</h4><ol class=\"steps\">" +
                     "".join(f"<li>{E(s)}</li>" for s in f.remediation) + "</ol>")
        if f.snippets:
            parts.append("<h4>أمثلة الإعداد / الشيفرة</h4>" + "".join(
                f'<div class="snip"><span class="lbl">{E(lbl)}</span><button class="copy" type="button">نسخ</button>'
                f"<pre>{E(code)}</pre></div>" for lbl, code in f.snippets.items()))
        if f.references:
            parts.append('<h4>مراجع</h4><div class="refs">' + "<br>".join(_link(u) for u in f.references) + "</div>")
        blocks.append(
            f'<details class="finding" id="f-{E(f.id)}" data-sev="{f.severity}"{" open" if f.severity in ("critical", "high") else ""}>'
            f'<summary><span class="sev s-{f.severity}">{f.severity_ar}</span><h3>{i}. {E(f.title)}</h3></summary>'
            f'<div class="body">{"".join(parts)}</div></details>')

    filters = '<button class="on" data-f="all" type="button">الكل</button>' + "".join(
        f'<button data-f="{s}" type="button">{SEVERITY_AR[s]} ({c[s]})</button>' for s in SEVERITIES if c[s])

    notes = "".join(f"<li>{E(n)}</li>" for n in r.notes)
    pages = "".join(f"<li>{E(u)}</li>" for u in r.pages_scanned)
    checks = "، ".join(E(x) for x in r.checks_run)

    no_findings = '<div class="panel">✅ لم تُكتشف أي ثغرات ضمن نطاق الفحوص الآلية.</div>' if not findings else ""

    return f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير الفحص الأمني — {E(host)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;600;700&display=swap" rel="stylesheet">
<style>{CSS}</style>
</head>
<body>
<div class="wrap">
<header class="top">
  <div>
    <h1>تقرير الفحص الأمني وخطة الإصلاح</h1>
    <div class="target">{E(r.target)}</div>
    <div class="muted" style="font-size:13.5px">التاريخ: <bdi dir="ltr">{E(r.started_at.replace('T', ' ')[:16])}</bdi> · المدة: {r.duration_s:.1f} ث · الصفحات: {len(r.pages_scanned)} · الطلبات: {r.requests_made} · الفحص النشط: {"مفعّل" if r.active_mode else "غير مفعّل"}</div>
  </div>
  <div class="grade">
    <div class="grade-badge g-{grade}" aria-label="التقدير">{grade}</div>
    <div><div style="font-size:28px;font-weight:800">{r.score()}<span class="muted" style="font-size:15px">/100</span></div>
    <div class="muted" style="max-width:220px;font-size:13.5px">{E(GRADE_TEXT[grade])}</div></div>
  </div>
</header>

<div class="cards">{cards}</div>

<h2>الملخص التنفيذي</h2>
<div class="panel">
  <p style="margin-top:0">{E(executive_summary(r))}</p>
  <div class="bar" role="img" aria-label="توزيع الثغرات حسب الخطورة">{bar}</div>
</div>

{"<h2>التوزيع حسب الفئة</h2><div class='table-scroll'><table><thead><tr><th>الفئة</th><th>عدد الثغرات</th></tr></thead><tbody>" + cat_rows + "</tbody></table></div>" if cat_rows else ""}

<h2>خطة الإصلاح ذات الأولوية</h2>
<p class="note">مرتّبة حسب الخطورة. ضع علامة ✓ عند إصلاح كل بند (تُحفظ في متصفحك)، ثم أعد الفحص للتحقق.</p>
{"<div class='table-scroll'><table><thead><tr><th>#</th><th>الثغرة</th><th>الخطورة</th><th>الجهد</th><th>المهلة المقترحة</th><th>تم</th></tr></thead><tbody>" + plan_rows + "</tbody></table></div>" if plan_rows else no_findings}

<h2>تفاصيل الثغرات وطرق الإصلاح</h2>
<div class="toolbar">{filters}<button id="expand" type="button">فتح الكل</button><button id="collapse" type="button">طي الكل</button><button type="button" onclick="window.print()">طباعة / PDF</button></div>
{"".join(blocks) or no_findings}

<h2>منهجية الفحص</h2>
<div class="panel note">
  <p style="margin-top:0">الفحوص المنفّذة: {checks}.</p>
  <p>الأداة تُجري فحصاً آلياً غير تدميري: تحليل الترويسات والشهادة وملفات تعريف الارتباط، زحف محدود داخل النطاق،
  البحث عن ملفات حساسة شائعة مع التحقق من محتواها، وتحليل الصفحات. في الوضع النشط تُرسل حمولات غير ضارة إلى معاملات GET الموجودة فقط.</p>
  {"<h4>ملاحظات</h4><ul>" + notes + "</ul>" if notes else ""}
  <details><summary>الصفحات المفحوصة ({len(r.pages_scanned)})</summary><ul class="urls">{pages}</ul></details>
</div>

<footer>
  أُنشئ بواسطة WebSec Scanner {__version__} · نتائج الفحص الآلي قد تتضمن نتائج إيجابية كاذبة أو تُغفل ثغرات منطقية؛
  لا يغني عن اختبار الاختراق اليدوي. استخدم الأداة فقط على مواقع تملكها أو لديك تصريح بفحصها.
</footer>
</div>
<script>{JS}</script>
</body>
</html>
"""


WRITERS: Dict[str, tuple] = {
    "html": (to_html, "html"),
    "md": (to_markdown, "md"),
    "json": (to_json, "json"),
}
