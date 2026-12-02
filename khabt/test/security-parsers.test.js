import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseClamOutput } from '../src/security/engines/clamav.js';
import { parseDefenderStatus, parseDefenderThreats } from '../src/security/engines/defender.js';
import { createPreview, takePreview } from '../src/security/preview.js';

test('ClamAV: يحلل سطور FOUND ويتجاهل غيرها', () => {
  const out = [
    '/home/u/Downloads/eicar.com: Eicar-Signature FOUND',
    '/home/u/My Docs/a: b.txt: Win.Trojan.Agent-1 FOUND',
    '/home/u/clean.txt: OK',
    '/home/u/x: ERROR: Access denied'
  ].join('\n');
  const t = parseClamOutput(out);
  assert.equal(t.length, 2);
  assert.equal(t[0].file, '/home/u/Downloads/eicar.com');
  assert.equal(t[0].threat, 'Eicar-Signature');
  assert.equal(t[1].file, '/home/u/My Docs/a: b.txt');
  assert.equal(t[1].threat, 'Win.Trojan.Agent-1');
});

test('Defender: يحلل حالة الحماية', () => {
  const s = parseDefenderStatus('\uFEFF{"enabled":true,"realtime":false,"service":true,"signatureVersion":"1.2.3","signatureUpdated":"2026-12-01T10:00:00.0000000+03:00"}');
  assert.equal(s.enabled, true);
  assert.equal(s.realtime, false);
  assert.equal(s.signatureVersion, '1.2.3');
});

test('Defender: يزيل بادئة file:_ ويوحّد التهديدات', () => {
  const json = JSON.stringify([{ id: '42', threat: 'Trojan:Win32/Test', resources: ['file:_C:\\Users\\a\\b.exe', 'containerfile:_C:\\x.zip'], time: '2026-12-02T00:00:00Z' }]);
  const t = parseDefenderThreats(json);
  assert.equal(t.length, 2);
  assert.equal(t[0].file, 'C:\\Users\\a\\b.exe');
  assert.equal(t[0].threat, 'Trojan:Win32/Test');
  assert.equal(t[0].engineId, '42');
});

test('Defender: مخرجات فارغة أو مفردة لا تنفجر', () => {
  assert.deepEqual(parseDefenderThreats(''), []);
  assert.equal(parseDefenderThreats(JSON.stringify({ id: 1, threat: 'x', resources: 'file:_C:\\a.exe' })).length, 1);
});

test('المعاينة: رمز واحد للاستخدام، ولا يقبل نوعاً مختلفاً', () => {
  const p = createPreview('threats', { items: [1] });
  assert.throws(() => takePreview(p.id, 'clean'), /عملية أخرى/);
  // بعد الرفض بسبب النوع يُستهلك الرمز أيضاً
  assert.throws(() => takePreview(p.id, 'threats'), /انتهت صلاحية/);
});

test('المعاينة: الرمز يعمل مرة واحدة فقط', () => {
  const p = createPreview('clean', { plan: [] });
  assert.deepEqual(takePreview(p.id, 'clean'), { plan: [] });
  assert.throws(() => takePreview(p.id, 'clean'), /انتهت صلاحية|لم تعد/);
});

test('المعاينة: رمز غير موجود يُرفض', () => {
  assert.throws(() => takePreview('deadbeef', 'clean'), /انتهت صلاحية/);
});
