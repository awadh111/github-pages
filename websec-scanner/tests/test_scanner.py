"""اختبارات شاملة باستخدام خوادم محلية: خادم مُعدّ بثغرات متعمدة وخادم مُحصَّن للتحقق من غياب النتائج الكاذبة."""

import html
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from websec_scanner.cli import main  # noqa: E402
from websec_scanner.crawler import parse_html  # noqa: E402
from websec_scanner.checks.content import _detect_libs  # noqa: E402
from websec_scanner.report import to_html, to_json, to_markdown  # noqa: E402
from websec_scanner.scanner import scan  # noqa: E402

VULN_INDEX = """<!doctype html><html><head><title>Shop</title>
<script src="/static/js/jquery-1.12.4.min.js"></script>
<script src="https://cdn.example.net/lib.js"></script>
</head><body>
<!-- TODO: remove before prod, db_pass = hunter2 -->
<a href="/search?q=shoes">search</a> <a href="/product?id=5">product</a> <a href="/login">login</a>
<form method="post" action="/subscribe"><input name="email"><input type="submit"></form>
Contact: sales@shop-demo.test
</body></html>"""

LOGIN = """<html><head><title>Login</title></head><body>
<form method="post" action="/login"><input name="user"><input type="password" name="pass"></form></body></html>"""


class VulnHandler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.29"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/5.6.40")
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_OPTIONS(self):
        self._send(200, b"", extra={"Allow": "GET, POST, OPTIONS, PUT, DELETE, TRACE"})

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        p = u.path
        if p == "/":
            return self._send(200, VULN_INDEX, extra={"Set-Cookie": "PHPSESSID=abc123; path=/"})
        if p == "/login":
            return self._send(200, LOGIN)
        if p == "/search":
            return self._send(200, f"<html><body>Results for {q.get('q', '')}</body></html>")
        if p == "/product":
            if "'" in q.get("id", ""):
                return self._send(500, "<html><body>You have an error in your SQL syntax; check the manual</body></html>")
            return self._send(200, "<html><body>Product 5</body></html>")
        if p == "/.git/HEAD":
            return self._send(200, b"ref: refs/heads/main\n", "text/plain")
        if p == "/.env":
            return self._send(200, b"APP_KEY=base64:xyz\nDB_PASSWORD=secret\nDB_HOST=localhost\n", "text/plain")
        if p == "/static/js/":
            return self._send(200, "<html><head><title>Index of /static/js</title></head><body>listing</body></html>")
        if p == "/static/js/jquery-1.12.4.min.js":
            return self._send(200, b"/*! jQuery v1.12.4 */", "application/javascript")
        if p == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /admin-backup/\n", "text/plain")
        return self._send(404, "<html><body>Not found</body></html>")


SECURE_INDEX = """<!doctype html><html><head><title>Secure</title><script src="/app.js"></script></head>
<body><a href="/about">about</a><form method="post" action="/contact">
<input type="hidden" name="csrf_token" value="x"><input name="msg"></form></body></html>"""


class SecureHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=()")
        self.send_header("Set-Cookie", "session=1; Path=/; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self._send(405, "")

    do_TRACE = do_OPTIONS

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        if p == "/":
            return self._send(200, SECURE_INDEX)
        if p == "/about":
            return self._send(200, "<html><body>About us</body></html>")
        if p == "/.well-known/security.txt":
            return self._send(200, "Contact: mailto:security@example.org\n", "text/plain")
        if p == "/app.js":
            return self._send(200, "console.log(1)", "application/javascript")
        # soft-404: كل المسارات الأخرى تعيد 200 بنفس الصفحة
        return self._send(200, "<html><body>Page not found</body></html>")


def _serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/"


class VulnerableSiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.url = _serve(VulnHandler)
        cls.result = scan(cls.url, delay=0, active=True, skip=["tls"])
        cls.ids = {f.id for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_expected_findings(self):
        expected = {
            "missing-csp", "missing-clickjacking", "missing-xcto", "missing-referrer-policy",
            "server-version-disclosure", "x-powered-by-disclosure", "cookie-no-httponly", "cookie-no-samesite",
            "cors-reflect-credentials", "dangerous-methods", "exposed-git", "exposed-env", "directory-listing",
            "vulnerable-js-library", "missing-sri", "sensitive-comments", "form-no-csrf", "insecure-form-action",
            "password-autocomplete", "missing-security-txt", "robots-sensitive", "email-disclosure",
            "reflected-xss", "sqli-error",
        }
        self.assertFalse(expected - self.ids, f"ثغرات لم تُكتشف: {expected - self.ids}")

    def test_secrets_are_masked_in_report(self):
        env = next(f for f in self.result.findings if f.id == "exposed-env")
        self.assertNotIn("secret", " ".join(env.evidence))

    def test_grade_is_failing(self):
        self.assertEqual(self.result.grade(), "F")

    def test_reports_render(self):
        h = to_html(self.result)
        self.assertIn('dir="rtl"', h)
        self.assertIn("خطة الإصلاح", h)
        self.assertNotIn("<b>wsx", h)  # أدلة XSS يجب أن تكون مُرمّزة داخل التقرير
        data = json.loads(to_json(self.result))
        self.assertEqual(data["grade"], "F")
        self.assertTrue(all("remediation" in f for f in data["findings"]))
        self.assertIn("## تفاصيل الثغرات", to_markdown(self.result))


class SecureSiteTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.url = _serve(SecureHandler)
        cls.result = scan(cls.url, delay=0, active=True, skip=["tls"])
        cls.ids = {f.id for f in cls.result.findings}

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_no_false_positives_on_soft_404(self):
        bad = {i for i in self.ids if i.startswith("exposed-")} | ({"directory-listing", "missing-security-txt"} & self.ids)
        self.assertFalse(bad, f"نتائج كاذبة: {bad}")

    def test_hardened_headers_pass(self):
        for fid in ("missing-csp", "missing-clickjacking", "missing-xcto", "cookie-no-httponly",
                    "cors-reflect-credentials", "dangerous-methods", "form-no-csrf", "server-version-disclosure"):
            self.assertNotIn(fid, self.ids)
        self.assertIn(self.result.grade(), ("A", "B"))


class UnitTests(unittest.TestCase):
    def test_lib_detection(self):
        self.assertTrue(_detect_libs("https://code.jquery.com/jquery-3.4.1.min.js"))
        self.assertFalse(_detect_libs("https://code.jquery.com/jquery-3.7.1.min.js"))
        self.assertTrue(_detect_libs("https://cdn.jsdelivr.net/npm/bootstrap@4.1.0/dist/js/bootstrap.min.js"))
        self.assertFalse(_detect_libs("https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.min.js"))
        self.assertTrue(_detect_libs("", "/*! jQuery v2.2.4 | (c) jQuery Foundation */"))

    def test_parser(self):
        p = parse_html('<a href="/x">x</a><form action="/f" method=POST><input type=password name=p></form>'
                       '<!-- api_key=1 -->', "https://a.test/")
        self.assertEqual(p.links, ["https://a.test/x"])
        self.assertEqual(p.forms[0].method, "post")
        self.assertEqual(p.comments, ["api_key=1"])

    def test_cli_requires_authorization(self):
        with open(os.devnull) as devnull:
            old = sys.stdin
            sys.stdin = devnull
            try:
                self.assertEqual(main(["https://example.invalid", "-q"]), 1)
            finally:
                sys.stdin = old

    def test_cli_end_to_end(self):
        srv, url = _serve(VulnHandler)
        try:
            with tempfile.TemporaryDirectory() as d:
                code = main([url, "--authorized", "-q", "--no-color", "--delay", "0", "--skip", "tls",
                             "-o", d, "--fail-on", "high"])
                self.assertEqual(code, 2)
                self.assertEqual(sorted(os.path.splitext(f)[1] for f in os.listdir(d)), [".html", ".json", ".md"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cli_kali_style_flags(self):
        srv, url = _serve(VulnHandler)
        try:
            with tempfile.TemporaryDirectory() as d:
                targets = os.path.join(d, "targets.txt")
                with open(targets, "w") as fh:
                    fh.write("# comment\n" + url + "\n")
                code = main(["-l", targets, "-y", "-q", "--lang", "en", "--no-color", "--delay", "0",
                             "-s", "tls,exposure", "-p", "3", "-f", "json", "-o", d])
                self.assertEqual(code, 0)
                reports = [f for f in os.listdir(d) if f.endswith(".json")]
                self.assertEqual(len(reports), 1)
                code = main(["-u", url, "-y", "-q", "--delay", "0", "-s", "tls", "-f", "json", "-o", d, "--fail-on", "critical"])
                self.assertEqual(code, 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cli_rejects_bad_options(self):
        self.assertEqual(main(["-u", "https://x.test", "-y", "-q", "-s", "nope"]), 1)
        self.assertEqual(main(["-u", "https://x.test", "-y", "-q", "-f", "pdf"]), 1)
        self.assertEqual(main(["--list-checks"]), 0)

    def test_english_titles_cover_kb(self):
        from websec_scanner.kb import KB, TITLE_EN
        self.assertEqual(set(KB), set(TITLE_EN))

    def test_html_escaping(self):
        from websec_scanner.kb import make
        from websec_scanner.models import ScanResult
        r = ScanResult(target="https://x.test/", started_at="now")
        r.findings = [make("reflected-xss", "https://x.test/?q=<script>", "<script>alert(1)</script>")]
        out = to_html(r)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn(html.escape("<script>alert(1)</script>"), out)


if __name__ == "__main__":
    unittest.main()
