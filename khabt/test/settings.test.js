import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.KHABT_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-set-'));
const { loadSettings, getSettings } = await import('../src/config.js');
const { applySettings, publicSettings } = await import('../src/settings.js');

test('الإعدادات العامة لا تكشف المفاتيح ولا كلمة سر الربط', async () => {
  await loadSettings();
  await applySettings({ providers: { openai: { apiKey: 'sk-secret-123' } } });
  const pub = publicSettings(false);
  assert.equal(pub.providers.openai.hasKey, true);
  assert.equal(JSON.stringify(pub).includes('sk-secret-123'), false);
  assert.equal(pub.lan.code, '');
});

test('الروابط غير الصالحة تُرفض', async () => {
  await assert.rejects(applySettings({ ollamaUrl: 'javascript:alert(1)' }), /http/);
  await assert.rejects(applySettings({ providers: { custom: { baseUrl: 'not a url' } } }), /غير صالح/);
});

test('مجلد الربط يجب أن يكون مساراً مطلقاً لمجلد موجود', async () => {
  await assert.rejects(applySettings({ links: { folders: ['relative/path'] } }), /مطلقاً/);
  await assert.rejects(applySettings({ links: { folders: ['/definitely/not/here/xyz'] } }), /غير موجود/);
});

test('تغيير الربط بالجوال يطلب إعادة التشغيل', async () => {
  const r = await applySettings({ lan: { enabled: true } });
  assert.equal(r.restartRequired, true);
  assert.equal(getSettings().lan.enabled, true);
});
