"""فحص HTTPS: التحويل من HTTP، صلاحية الشهادة، وبروتوكولات TLS القديمة."""

from __future__ import annotations

import datetime as dt
import socket
import ssl
import urllib.parse

from ..kb import make

NAME = "tls"
TITLE = "التشفير وشهادة TLS"

EXPIRY_WARN_DAYS = 21


def _cert_info(host: str, port: int, timeout: float):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return s.getpeercert(), s.version()


def _supports(host: str, port: int, version, timeout: float) -> bool:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError):
        return False


def run(ctx):
    out = []
    parts = urllib.parse.urlsplit(ctx.final_url)
    host = parts.hostname or ""
    timeout = ctx.client.timeout

    if not ctx.is_https:
        https_url = urllib.parse.urlunsplit(("https", parts.netloc, parts.path or "/", "", ""))
        probe = ctx.client.get(https_url, max_body=1024)
        if probe.ok and probe.status < 500:
            out.append(make("no-https-redirect", ctx.final_url,
                            f"{https_url} يعمل، لكن {ctx.final_url} لا يحوّل إليه"))
        else:
            out.append(make("tls-not-used", ctx.final_url))
        return out

    # هل يتم تحويل HTTP إلى HTTPS؟
    http_url = urllib.parse.urlunsplit(("http", parts.hostname + (f":{parts.port}" if parts.port and parts.port != 443 else ""),
                                        parts.path or "/", "", ""))
    if not parts.port or parts.port == 443:
        r = ctx.client.get(http_url, follow_redirects=False, max_body=1024)
        if r.ok:
            loc = r.header("Location")
            if not (r.status in (301, 302, 307, 308) and loc.lower().startswith("https://")):
                out.append(make("no-https-redirect", http_url, f"HTTP {r.status} بدون تحويل إلى https"))

    if host in ctx.client.tls_errors:
        out.append(make("cert-invalid", ctx.final_url, ctx.client.tls_errors[host]))

    port = parts.port or 443
    try:
        cert, version = _cert_info(host, port, timeout)
        not_after = cert.get("notAfter")
        if not_after:
            expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), dt.timezone.utc)
            days = (expires - dt.datetime.now(dt.timezone.utc)).days
            ctx.notes.append(f"شهادة TLS تنتهي في {expires:%Y-%m-%d} (بعد {days} يوماً)، البروتوكول: {version}")
            if days < 0:
                out.append(make("cert-expired", ctx.final_url, f"انتهت في {expires:%Y-%m-%d}"))
            elif days < EXPIRY_WARN_DAYS:
                out.append(make("cert-expiring", ctx.final_url, f"تنتهي في {expires:%Y-%m-%d} (بعد {days} يوماً)"))
    except ssl.SSLCertVerificationError as e:
        if host not in ctx.client.tls_errors:
            out.append(make("cert-invalid", ctx.final_url, getattr(e, "verify_message", str(e))))
    except (OSError, ssl.SSLError) as e:
        ctx.notes.append(f"تعذّر الاتصال المباشر لفحص الشهادة ({type(e).__name__}) — تم تخطي فحص الشهادة والبروتوكولات.")
        return out

    weak = [name for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1))
            if _supports(host, port, v, timeout)]
    if weak:
        out.append(make("tls-weak-protocol", ctx.final_url, "البروتوكولات المدعومة: " + "، ".join(weak)))
    return out
