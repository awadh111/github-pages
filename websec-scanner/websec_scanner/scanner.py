"""منسّق الفحص: يجلب الصفحة الأولى، يزحف، يشغّل الفحوص، ويدمج النتائج."""

from __future__ import annotations

import datetime as dt
import time
import traceback
import urllib.parse
from typing import Callable, Iterable, List, Optional

from .checks import ScanContext, all_checks
from .crawler import Crawler
from .http import HttpClient, RequestBudgetExceeded
from .models import Finding, ScanResult
from .term import _


class ScanError(Exception):
    pass


def normalize_target(target: str) -> str:
    target = target.strip()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    parts = urllib.parse.urlsplit(target)
    if not parts.hostname:
        raise ScanError(f"عنوان غير صالح: {target}")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))


def merge_findings(findings: Iterable[Finding]) -> List[Finding]:
    merged = {}
    for f in findings:
        if f.id in merged:
            for u in f.affected:
                merged[f.id].add(url=u)
            for e in f.evidence:
                merged[f.id].add(evidence=e)
        else:
            merged[f.id] = f
    return list(merged.values())


def scan(target: str, *, max_pages: int = 20, max_depth: int = 3, timeout: float = 10.0, delay: float = 0.1,
         max_requests: int = 400, active: bool = False, skip: Optional[Iterable[str]] = None,
         log: Callable[..., None] = lambda *a: None, client: Optional[HttpClient] = None) -> ScanResult:
    skip = set(skip or [])
    started = time.monotonic()
    explicit_scheme = target.strip().startswith(("http://", "https://"))
    url = normalize_target(target)
    client = client or HttpClient(timeout=timeout, delay=delay, max_requests=max_requests)
    result = ScanResult(target=url, started_at=dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                        active_mode=active)

    log("info", _(f"الاتصال بـ {url}", f"Connecting to {url}"))
    base = client.get(url)
    if not base.ok and not explicit_scheme:
        url = "http://" + url.split("://", 1)[1]
        log("warn", _(f"HTTPS غير متاح، تجربة {url}", f"HTTPS unavailable, trying {url}"))
        base = client.get(url)
    if not base.ok:
        raise ScanError(_(f"تعذّر الوصول إلى الموقع: {base.error}", f"Target unreachable: {base.error}"))
    if base.history:
        log("info", _(f"تم التحويل إلى {base.url}", f"Redirected to {base.url}"))

    log("info", _("الزحف على صفحات الموقع…", "Crawling site…"))
    pages = Crawler(client, max_pages=max_pages, max_depth=max_depth, log=log).crawl(base.url, first=base)
    result.pages_scanned = [p.url for p in pages]

    ctx = ScanContext(target=url, client=client, base=base, pages=pages, active=active, log=log)
    findings: List[Finding] = []
    for module in all_checks():
        if module.NAME in skip or (module.NAME == "active" and not active):
            continue
        log("info", _(f"فحص: {module.TITLE}", f"Module: {module.NAME}"))
        result.checks_run.append(module.TITLE)
        try:
            new = module.run(ctx)
            findings.extend(new)
            for f in new:
                log("finding", f)
        except RequestBudgetExceeded as e:
            ctx.notes.append(f"{module.TITLE}: {e}")
        except Exception as e:  # noqa: BLE001 - one broken check must not kill the scan
            ctx.notes.append(f"خطأ أثناء فحص «{module.TITLE}»: {type(e).__name__}: {e}")
            log("verbose", traceback.format_exc())

    if client.tls_errors and "tls" in skip:
        ctx.notes.append("أخطاء TLS: " + "; ".join(f"{h}: {m}" for h, m in client.tls_errors.items()))

    result.findings = merge_findings(findings)
    result.notes = ctx.notes
    result.requests_made = client.requests_made
    result.finished_at = dt.datetime.now().astimezone().isoformat(timespec="seconds")
    result.duration_s = time.monotonic() - started
    return result
