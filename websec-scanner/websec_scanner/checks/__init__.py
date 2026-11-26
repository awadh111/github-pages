"""وحدات الفحص. كل وحدة تعرّف NAME و TITLE و run(ctx) -> list[Finding]."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from ..crawler import Page
from ..http import HttpClient, Response
from ..models import Finding


@dataclass
class ScanContext:
    target: str
    client: HttpClient
    base: Response
    pages: List[Page] = field(default_factory=list)
    active: bool = False
    log: Callable[[str], None] = lambda m: None
    notes: List[str] = field(default_factory=list)

    @property
    def final_url(self) -> str:
        return self.base.url

    @property
    def origin(self) -> str:
        p = urllib.parse.urlsplit(self.final_url)
        return f"{p.scheme}://{p.netloc}"

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.final_url).hostname or ""

    @property
    def is_https(self) -> bool:
        return self.final_url.startswith("https://")

    def url(self, path: str) -> str:
        return urllib.parse.urljoin(self.origin + "/", path.lstrip("/"))


def all_checks():
    from . import headers, tls, cookies, cors, exposure, methods, content, active
    return [tls, headers, cookies, cors, methods, exposure, content, active]
