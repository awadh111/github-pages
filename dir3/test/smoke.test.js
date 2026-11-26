'use strict';
// اختبار شامل: خادم هدف ضعيف محلي + تشغيل فحص كامل عبر واجهة درع البرمجية

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dir3-test-'));
const { server } = require('../server');
const { parseTarget, isPrivateIp } = require('../src/targets');

let target, base, targetPort;

before(async () => {
  target = http.createServer((req, res) => {
    if (req.url === '/.env') return res.end('DB_HOST=localhost\nDB_PASSWORD=supersecret\n');
    if (req.url === '/.git/HEAD') return res.end('ref: refs/heads/main\n');
    res.writeHead(req.url === '/' ? 200 : 404, {
      'Content-Type': 'text/html',
      Server: 'nginx/1.18.0',
      'X-Powered-By': 'PHP/7.4.3',
      'Set-Cookie': 'session_id=abcdef123456; Path=/',
      'Access-Control-Allow-Origin': req.headers.origin || '*',
      'Access-Control-Allow-Credentials': 'true'
    });
    res.end('<html><head><title>Shop</title></head><body>hi</body></html>');
  });
  await new Promise((r) => target.listen(0, '127.0.0.1', r));
  targetPort = target.address().port;
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(() => {
  target.close();
  server.close();
});

async function call(p, opts = {}) {
  const res = await fetch(base + p, {
    method: opts.method || 'GET',
    headers: opts.body ? { 'Content-Type': 'application/json' } : {},
    body: opts.body ? JSON.stringify(opts.body) : undefined
  });
  return { status: res.status, body: await res.json() };
}

test('تحليل الأهداف', () => {
  assert.deepStrictEqual(parseTarget('Example.com').host, 'example.com');
  assert.strictEqual(parseTarget('http://1.2.3.4:8080/x').port, 8080);
  assert.throws(() => parseTarget('ftp://x.com'));
  assert.throws(() => parseTarget('bad host!'));
  assert.ok(isPrivateIp('10.1.2.3') && isPrivateIp('127.0.0.1') && isPrivateIp('::1') && isPrivateIp('::ffff:192.168.1.1'));
  assert.ok(!isPrivateIp('8.8.8.8'));
});

test('رفض الفحص بدون إقرار، ورفض العناوين الداخلية افتراضياً', async () => {
  delete process.env.ALLOW_PRIVATE;
  let r = await call('/api/scans', { method: 'POST', body: { target: '127.0.0.1' } });
  assert.strictEqual(r.status, 400);
  r = await call('/api/scans', { method: 'POST', body: { target: '127.0.0.1', authorized: true } });
  assert.strictEqual(r.status, 400);
  assert.match(r.body.error, /داخلي/);
});

test('فحص كامل لتطبيق ويب ضعيف', { timeout: 60000 }, async () => {
  process.env.ALLOW_PRIVATE = '1';
  const r = await call('/api/scans', {
    method: 'POST',
    body: { target: `http://127.0.0.1:${targetPort}`, type: 'web', authorized: true }
  });
  assert.strictEqual(r.status, 201, JSON.stringify(r.body));
  let scan;
  for (let i = 0; i < 100; i++) {
    scan = (await call('/api/scans/' + r.body.id)).body;
    if (scan.status === 'done' || scan.status === 'failed') break;
    await new Promise((res) => setTimeout(res, 300));
  }
  assert.strictEqual(scan.status, 'done', scan.error);
  const keys = scan.findings.map((f) => f.key);
  for (const k of ['file:/.env', 'file:/.git/HEAD', 'hdr:csp', 'hdr:xfo', 'cookie:session_id', 'web:cors', 'comp:banner', 'tls:none']) {
    assert.ok(keys.includes(k), 'missing ' + k + ' in ' + keys.join(','));
  }
  assert.ok(keys.some((k) => k.startsWith('comp:outdated')));
  assert.ok(scan.score < 40);
  // تم إخفاء الأسرار في الدليل
  const env = scan.findings.find((f) => f.key === 'file:/.env');
  assert.ok(!env.evidence.includes('supersecret'));

  // تحديث حالة نتيجة
  const f = scan.findings.find((x) => x.key === 'hdr:csp');
  const p = await call(`/api/scans/${scan.id}/findings/${f.id}`, { method: 'PATCH', body: { status: 'false_positive' } });
  assert.strictEqual(p.status, 200);

  const stats = (await call('/api/stats?range=30')).body;
  assert.ok(stats.openCritical >= 2);
  assert.strictEqual(stats.assets, 1);
  const findings = (await call('/api/findings?sev=c')).body;
  assert.ok(findings.length >= 2);
});
