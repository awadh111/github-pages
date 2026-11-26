"""عميل HTTP بسيط مبني على المكتبة القياسية مع: حد لعدد الطلبات، تأخير بين الطلبات،
تتبّع يدوي لإعادة التوجيه، وتسجيل أخطاء شهادات TLS بدلاً من إيقاف الفحص."""

from __future__ import annotations

import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import Message
from typing import Dict, List, Optional

from . import __version__

USER_AGENT = f"WebSecScanner/{__version__} (authorized security assessment)"
DEFAULT_MAX_BODY = 2 * 1024 * 1024
REDIRECT_CODES = {301, 302, 303, 307, 308}


@dataclass
class Response:
    url: str
    status: int = 0
    headers: Message = field(default_factory=Message)
    body: bytes = b""
    history: List[str] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    @property
    def text(self) -> str:
        charset = "utf-8"
        ctype = self.headers.get("Content-Type", "") if self.headers else ""
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")

    def header(self, name: str, default: str = "") -> str:
        return (self.headers.get(name) if self.headers else None) or default

    def header_all(self, name: str) -> List[str]:
        return (self.headers.get_all(name) if self.headers else None) or []

    @property
    def content_type(self) -> str:
        return self.header("Content-Type").split(";")[0].strip().lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type or (not self.content_type and b"<html" in self.body[:2048].lower())


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class RequestBudgetExceeded(Exception):
    pass


class HttpClient:
    def __init__(self, timeout: float = 10.0, delay: float = 0.0, max_requests: int = 400,
                 user_agent: str = USER_AGENT, extra_headers: Optional[Dict[str, str]] = None):
        self.timeout = timeout
        self.delay = delay
        self.max_requests = max_requests
        self.user_agent = user_agent
        self.extra_headers = extra_headers or {}
        self.requests_made = 0
        self.tls_errors: Dict[str, str] = {}
        self._last = 0.0
        self._verified = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect)
        self._unverified = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ssl._create_unverified_context()), _NoRedirect)  # noqa: S323

    def _throttle(self) -> None:
        if self.requests_made >= self.max_requests:
            raise RequestBudgetExceeded(f"تم بلوغ الحد الأقصى للطلبات ({self.max_requests})")
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()
        self.requests_made += 1

    def request(self, url: str, method: str = "GET", headers: Optional[Dict[str, str]] = None,
                follow_redirects: bool = True, max_body: int = DEFAULT_MAX_BODY, max_redirects: int = 8) -> Response:
        history: List[str] = []
        current = url
        for _ in range(max_redirects + 1):
            resp = self._single(current, method, headers, max_body)
            resp.history = history
            if (follow_redirects and resp.status in REDIRECT_CODES and resp.header("Location")):
                history.append(current)
                current = urllib.parse.urljoin(current, resp.header("Location"))
                if resp.status == 303:
                    method = "GET"
                continue
            return resp
        resp.error = resp.error or "عدد كبير من عمليات إعادة التوجيه"
        return resp

    def get(self, url: str, **kw) -> Response:
        return self.request(url, "GET", **kw)

    def _single(self, url: str, method: str, headers: Optional[Dict[str, str]], max_body: int) -> Response:
        self._throttle()
        hdrs = {"User-Agent": self.user_agent, "Accept": "*/*", **self.extra_headers, **(headers or {})}
        req = urllib.request.Request(url, method=method, headers=hdrs)
        host = urllib.parse.urlsplit(url).hostname or ""
        opener = self._unverified if host in self.tls_errors else self._verified
        try:
            raw = opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:  # 3xx/4xx/5xx still carry a useful response
            raw = e
        except urllib.error.URLError as e:
            reason = e.reason
            if isinstance(reason, ssl.SSLCertVerificationError) and host not in self.tls_errors:
                self.tls_errors[host] = getattr(reason, "verify_message", None) or str(reason)
                self.requests_made -= 1
                return self._single(url, method, headers, max_body)
            return Response(url=url, error=f"{type(reason).__name__}: {reason}")
        except (socket.timeout, TimeoutError):
            return Response(url=url, error="انتهت مهلة الاتصال")
        except (ConnectionError, OSError, ValueError) as e:
            return Response(url=url, error=f"{type(e).__name__}: {e}")
        try:
            body = raw.read(max_body) if method != "HEAD" else b""
        except Exception:  # noqa: BLE001 - truncated/aborted bodies are fine
            body = b""
        finally:
            try:
                raw.close()
            except Exception:  # noqa: BLE001
                pass
        return Response(url=url, status=getattr(raw, "status", None) or raw.getcode() or 0,
                        headers=raw.headers or Message(), body=body)
