"""زاحف محدود يبقى داخل نفس النطاق ويستخرج الروابط والنماذج والسكربتات والتعليقات."""

from __future__ import annotations

import urllib.parse
from collections import deque
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable, Dict, List, Optional

from .http import HttpClient, RequestBudgetExceeded, Response

SKIP_EXT = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".ico", ".pdf", ".zip", ".gz", ".mp4",
            ".mp3", ".woff", ".woff2", ".ttf", ".eot", ".css", ".js", ".xml", ".json", ".avif", ".exe",
            ".dmg", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rar", ".7z", ".tar")
SKIP_WORDS = ("logout", "signout", "sign-out", "log-out", "delete", "remove", "destroy")


@dataclass
class Form:
    action: str
    method: str
    inputs: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class ParsedPage:
    links: List[str] = field(default_factory=list)
    scripts: List[Dict[str, str]] = field(default_factory=list)     # {src, integrity}
    resources: List[Dict[str, str]] = field(default_factory=list)   # {tag, url}
    forms: List[Form] = field(default_factory=list)
    comments: List[str] = field(default_factory=list)
    inline_scripts: List[str] = field(default_factory=list)
    title: str = ""


class PageParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base = base_url
        self.page = ParsedPage()
        self._form: Optional[Form] = None
        self._in_title = False
        self._in_script = False

    def _abs(self, value: Optional[str]) -> Optional[str]:
        if not value:
            return None
        value = value.strip()
        if value.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            return None
        return urllib.parse.urljoin(self.base, value)

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "base" and a.get("href"):
            self.base = urllib.parse.urljoin(self.base, a["href"])
        elif tag == "a":
            u = self._abs(a.get("href"))
            if u:
                self.page.links.append(u)
        elif tag == "script":
            self._in_script = True
            if a.get("src"):
                u = self._abs(a["src"])
                if u:
                    self.page.scripts.append({"src": u, "integrity": a.get("integrity", "")})
                    self.page.resources.append({"tag": "script", "url": u})
        elif tag == "link":
            rel = a.get("rel", "").lower()
            u = self._abs(a.get("href"))
            if u and ("stylesheet" in rel or "preload" in rel):
                self.page.resources.append({"tag": "link", "url": u})
                if "stylesheet" in rel:
                    self.page.scripts.append({"src": u, "integrity": a.get("integrity", ""), "kind": "css"})
        elif tag in ("img", "iframe", "audio", "video", "source", "embed", "object"):
            u = self._abs(a.get("src") or a.get("data"))
            if u:
                self.page.resources.append({"tag": tag, "url": u})
            if tag == "iframe" and u:
                self.page.links.append(u)
        elif tag == "form":
            action = self._abs(a.get("action")) or self.base
            self._form = Form(action=action, method=(a.get("method") or "get").lower())
            self.page.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button") and self._form is not None:
            self._form.inputs.append({
                "tag": tag, "type": a.get("type", "text" if tag == "input" else tag).lower(),
                "name": a.get("name", ""), "value": a.get("value", ""), "autocomplete": a.get("autocomplete", ""),
            })
        elif tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "title":
            self._in_title = False
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_title:
            self.page.title += data.strip()
        elif self._in_script and data.strip():
            self.page.inline_scripts.append(data[:5000])

    def handle_comment(self, data):
        if data.strip():
            self.page.comments.append(data.strip()[:500])


def parse_html(html: str, base_url: str) -> ParsedPage:
    p = PageParser(base_url)
    try:
        p.feed(html)
        p.close()
    except Exception:  # noqa: BLE001 - malformed HTML should not abort the scan
        pass
    return p.page


@dataclass
class Page:
    url: str
    response: Response
    parsed: ParsedPage


def normalize(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc.lower(), path, parts.query, ""))


def same_site(url: str, origin_host: str) -> bool:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    origin_host = origin_host.lower()
    return host == origin_host or host == "www." + origin_host or "www." + host == origin_host


class Crawler:
    def __init__(self, client: HttpClient, max_pages: int = 20, max_depth: int = 3,
                 log: Callable[[str], None] = lambda m: None):
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.log = log

    def crawl(self, start_url: str, first: Optional[Response] = None) -> List[Page]:
        host = urllib.parse.urlsplit(start_url).hostname or ""
        queue = deque([(normalize(start_url), 0)])
        seen = {normalize(start_url)}
        pages: List[Page] = []
        while queue and len(pages) < self.max_pages:
            url, depth = queue.popleft()
            try:
                resp = first if (first is not None and not pages) else self.client.get(url)
            except RequestBudgetExceeded:
                break
            if not resp.ok:
                continue
            final = resp.url
            if not resp.is_html or not same_site(final, host):
                continue
            parsed = parse_html(resp.text, final)
            pages.append(Page(url=final, response=resp, parsed=parsed))
            self.log(f"  • صفحة: {final} [{resp.status}]")
            if depth >= self.max_depth:
                continue
            for link in parsed.links:
                n = normalize(link)
                lower = n.lower()
                if (n in seen or not n.startswith(("http://", "https://")) or not same_site(n, host)
                        or urllib.parse.urlsplit(lower).path.endswith(SKIP_EXT)
                        or any(w in lower for w in SKIP_WORDS)):
                    continue
                seen.add(n)
                queue.append((n, depth + 1))
        return pages
