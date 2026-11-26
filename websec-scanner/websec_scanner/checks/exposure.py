"""البحث عن ملفات ومسارات حساسة مكشوفة، مع حماية من النتائج الكاذبة (soft-404)."""

from __future__ import annotations

import re
import uuid

from ..http import RequestBudgetExceeded
from ..kb import make

NAME = "exposure"
TITLE = "الملفات والمسارات الحساسة"

ENV_RE = re.compile(rb"^\s*[A-Z][A-Z0-9_]{2,}\s*=", re.M)
SQL_RE = re.compile(rb"(CREATE TABLE|INSERT INTO|DROP TABLE|-- MySQL dump|PostgreSQL database dump)", re.I)


def _not_html(r):
    return b"<html" not in r.body[:1000].lower() and b"<!doctype" not in r.body[:1000].lower()


PROBES = [
    ("/.git/HEAD", "exposed-git", lambda r: r.body.startswith(b"ref:") or re.fullmatch(rb"[0-9a-f]{40}\s*", r.body)),
    ("/.git/config", "exposed-git", lambda r: b"[core]" in r.body and _not_html(r)),
    ("/.svn/entries", "exposed-svn", lambda r: _not_html(r) and (r.body[:3].strip().isdigit() or b"svn" in r.body[:500])),
    ("/.svn/wc.db", "exposed-svn", lambda r: r.body.startswith(b"SQLite format 3")),
    ("/.hg/requires", "exposed-svn", lambda r: _not_html(r) and b"revlog" in r.body),
    ("/.env", "exposed-env", lambda r: _not_html(r) and len(ENV_RE.findall(r.body)) >= 2),
    ("/.env.production", "exposed-env", lambda r: _not_html(r) and len(ENV_RE.findall(r.body)) >= 2),
    ("/.env.local", "exposed-env", lambda r: _not_html(r) and len(ENV_RE.findall(r.body)) >= 2),
    ("/.DS_Store", "exposed-ds-store", lambda r: r.body[:8] == b"\x00\x00\x00\x01Bud1"),
    ("/.htpasswd", "exposed-config", lambda r: _not_html(r) and re.search(rb"^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", r.body, re.M)),
    ("/wp-config.php.bak", "exposed-config", lambda r: b"DB_PASSWORD" in r.body or b"<?php" in r.body),
    ("/wp-config.php~", "exposed-config", lambda r: b"DB_PASSWORD" in r.body or b"<?php" in r.body),
    ("/wp-config.php.save", "exposed-config", lambda r: b"DB_PASSWORD" in r.body or b"<?php" in r.body),
    ("/config.php.bak", "exposed-config", lambda r: b"<?php" in r.body),
    ("/web.config.bak", "exposed-config", lambda r: b"<configuration" in r.body),
    ("/config/database.yml", "exposed-config", lambda r: _not_html(r) and b"password" in r.body.lower() and b"adapter" in r.body),
    ("/backup.zip", "exposed-backup", lambda r: r.body.startswith(b"PK\x03\x04")),
    ("/backup.tar.gz", "exposed-backup", lambda r: r.body.startswith(b"\x1f\x8b")),
    ("/site.zip", "exposed-backup", lambda r: r.body.startswith(b"PK\x03\x04")),
    ("/www.zip", "exposed-backup", lambda r: r.body.startswith(b"PK\x03\x04")),
    ("/backup.sql", "exposed-backup", lambda r: _not_html(r) and SQL_RE.search(r.body[:200000])),
    ("/dump.sql", "exposed-backup", lambda r: _not_html(r) and SQL_RE.search(r.body[:200000])),
    ("/database.sql", "exposed-backup", lambda r: _not_html(r) and SQL_RE.search(r.body[:200000])),
    ("/db.sql", "exposed-backup", lambda r: _not_html(r) and SQL_RE.search(r.body[:200000])),
    ("/phpinfo.php", "exposed-phpinfo", lambda r: b"phpinfo()" in r.body or b"PHP Version" in r.body and b"PHP License" in r.body),
    ("/info.php", "exposed-phpinfo", lambda r: b"phpinfo()" in r.body or b"PHP Version" in r.body and b"PHP License" in r.body),
    ("/server-status", "exposed-server-status", lambda r: b"Apache Server Status" in r.body),
    ("/phpmyadmin/", "exposed-admin-panel", lambda r: b"phpMyAdmin" in r.body and b"password" in r.body.lower()),
    ("/adminer.php", "exposed-admin-panel", lambda r: b"Adminer" in r.body and b"password" in r.body.lower()),
    ("/admin/", "exposed-admin-panel", lambda r: r.is_html and b'type="password"' in r.body.lower().replace(b"'", b'"')),
    ("/wp-login.php", "exposed-admin-panel", lambda r: b"user_login" in r.body and b"wp-submit" in r.body),
]

SENSITIVE_ROBOTS = re.compile(r"(admin|backup|private|secret|config|internal|db|sql|staging|dev|test|old|tmp|\.git|\.env|panel|dashboard)", re.I)


def _fingerprint(r):
    return (r.status, len(r.body) // 64)


def run(ctx):
    client = ctx.client
    baseline = client.get(ctx.url(f"/{uuid.uuid4().hex}.txt"), max_body=262144)
    baseline_dir = client.get(ctx.url(f"/{uuid.uuid4().hex}/"), max_body=262144)
    soft = {_fingerprint(baseline), _fingerprint(baseline_dir)} if baseline.ok and baseline.status == 200 else set()
    if soft:
        ctx.notes.append("الخادم يعيد 200 للمسارات غير الموجودة (soft-404)؛ تم التحقق من محتوى الملفات لتجنّب النتائج الكاذبة.")

    found = {}
    try:
        for path, fid, validator in PROBES:
            r = client.get(ctx.url(path), follow_redirects=False, max_body=262144)
            if not r.ok or r.status != 200 or not r.body:
                continue
            if soft and _fingerprint(r) in soft and r.body == baseline.body:
                continue
            try:
                hit = bool(validator(r))
            except Exception:  # noqa: BLE001
                hit = False
            if hit:
                f = found.setdefault(fid, make(fid))
                snippet = r.body[:120].decode("utf-8", "replace").replace("\n", " ⏎ ")
                if fid in ("exposed-env", "exposed-config"):
                    snippet = re.sub(r"=\s*\S+", "=****", snippet)  # لا نعرض الأسرار في التقرير
                f.add(ctx.url(path), f"{path} → HTTP 200: {snippet}")

        # security.txt
        has_sectxt = False
        for path in ("/.well-known/security.txt", "/security.txt"):
            r = client.get(ctx.url(path), max_body=32768)
            if r.ok and r.status == 200 and b"contact:" in r.body.lower() and _not_html(r):
                has_sectxt = True
                break
        if not has_sectxt:
            found["missing-security-txt"] = make("missing-security-txt", ctx.url("/.well-known/security.txt"))

        # robots.txt
        r = client.get(ctx.url("/robots.txt"), max_body=65536)
        if r.ok and r.status == 200 and _not_html(r):
            paths = [ln.split(":", 1)[1].strip() for ln in r.text.splitlines()
                     if ln.lower().startswith("disallow:") and ln.split(":", 1)[1].strip()]
            sensitive = [p for p in paths if SENSITIVE_ROBOTS.search(p)]
            if sensitive:
                found["robots-sensitive"] = make("robots-sensitive", ctx.url("/robots.txt"),
                                                 "Disallow: " + "، ".join(sensitive[:12]))
    except RequestBudgetExceeded as e:
        ctx.notes.append(str(e))
    return list(found.values())
