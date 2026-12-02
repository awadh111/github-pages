import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isPrivateIp, assertPublicUrl, htmlToText } from '../src/tools/net.js';

test('العناوين الداخلية تُصنَّف خاصة', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.1.5', '172.16.0.1', '169.254.1.1', '::1', 'fd00::1', '::ffff:10.0.0.1']) {
    assert.equal(isPrivateIp(ip), true, ip);
  }
  assert.equal(isPrivateIp('8.8.8.8'), false);
});

test('SSRF: يرفض localhost والعناوين الداخلية والبروتوكولات غير http', async () => {
  await assert.rejects(assertPublicUrl('http://127.0.0.1:3939/api/settings'), /داخلية/);
  await assert.rejects(assertPublicUrl('http://[::1]/'), /داخلية/);
  await assert.rejects(assertPublicUrl('file:///etc/passwd'), /http/);
  await assert.rejects(assertPublicUrl('http://192.168.0.1/'), /داخلية/);
});

test('تحويل HTML إلى نص يتجاهل السكربت والأنماط', () => {
  const t = htmlToText('<html><head><title>x</title><style>p{}</style></head><body><script>alert(1)</script><p>مرحبا &amp; أهلا</p></body></html>');
  assert.match(t, /مرحبا & أهلا/);
  assert.doesNotMatch(t, /alert|p\{\}/);
});
