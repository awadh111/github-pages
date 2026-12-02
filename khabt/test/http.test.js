import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

const PORT = 39400 + Math.floor(Math.random() * 500);
process.env.KHABT_PORT = String(PORT);
process.env.KHABT_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-http-'));
const { createApp } = await import('../src/app.js');
const { loadSettings } = await import('../src/config.js');

const base = `http://127.0.0.1:${PORT}`;
let server;

// طلب خام لضبط Host header (fetch لا يسمح بتغييره)
const raw = (method, p, headers = {}, body) => new Promise((resolve, reject) => {
  const req = http.request({ host: '127.0.0.1', port: PORT, method, path: p, headers }, res => {
    let d = '';
    res.on('data', c => d += c);
    res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: d }));
  });
  req.on('error', reject);
  if (body) req.write(body);
  req.end();
});

before(async () => {
  await loadSettings();
  server = createApp();
  await new Promise(r => server.listen(PORT, '127.0.0.1', r));
});
after(() => new Promise(r => server.close(r)));

test('الصفحة الرئيسية تُخدم مع سياسة CSP صارمة', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(await r.text(), /<html lang="ar" dir="rtl"/);
});

test('DNS rebinding: Host غير معروف يُرفض', async () => {
  const r = await raw('GET', '/api/health', { Host: 'evil.example:' + PORT });
  assert.equal(r.status, 403);
});

test('الكتابة للأمن تتطلب JSON (تمنع النماذج المزوّرة من صفحات أخرى)', async () => {
  const r = await fetch(base + '/api/security/scan', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{"kind":"quick"}' });
  assert.equal(r.status, 415);
});

test('طلب كتابة من أصل مختلف يُرفض', async () => {
  const r = await fetch(base + '/api/settings', { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example' }, body: '{}' });
  assert.equal(r.status, 403);
});

test('مسار الملفات لا يخرج من مجلد public', async () => {
  const r = await raw('GET', '/..%2F..%2Fpackage.json');
  assert.notEqual(r.status, 200);
  const r2 = await raw('GET', '/%2e%2e/%2e%2e/etc/passwd');
  assert.notEqual(r2.status, 200);
});

test('طلب دردشة بلا نموذج يعيد خطأ 400 عربياً وليس 500', async () => {
  const r = await fetch(base + '/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ messages: [{ role: 'user', content: 'x' }] }) });
  assert.equal(r.status, 400);
  const j = await r.json();
  assert.match(j.error, /نموذج/);
});

test('الحماية متاحة للجهاز نفسه (الطلب من loopback)', async () => {
  // الطلب من هذا الجهاز محلي؛ نتحقق أن المسار موجود ويستجيب للمحلي
  const r = await fetch(base + '/api/security/status');
  assert.equal(r.status, 200);
});

test('مسار API غير موجود يعيد 404 بصيغة JSON', async () => {
  const r = await fetch(base + '/api/nope');
  assert.equal(r.status, 404);
  assert.ok((await r.json()).error);
});
