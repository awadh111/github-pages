import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

// نوجّه الملفات المؤقتة إلى مجلد اختبار حتى لا نلمس مجلد المؤقت الحقيقي
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-clean-'));
process.env.KHABT_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-data-'));
process.env.TMPDIR = root;
process.env.TEMP = root;
process.env.TMP = root;
const { planClean, executeClean } = await import('../src/security/cleaner.js');

test('التنظيف يعدّ عناصر المؤقت ويحذفها بعد المعاينة فقط', async () => {
  await fsp.writeFile(path.join(root, 'a.tmp'), 'x'.repeat(1000));
  await fsp.mkdir(path.join(root, 'sub'));
  await fsp.writeFile(path.join(root, 'sub', 'b.tmp'), 'y'.repeat(500));
  const plan = await planClean(['temp']);
  const temp = plan.find(c => c.id === 'temp');
  assert.ok(temp.count >= 2);
  assert.ok(temp.bytes >= 1500);
  const r = await executeClean(plan);
  assert.equal(r.results.find(x => x.id === 'temp').failed, 0);
  assert.deepEqual(fs.readdirSync(root), []);
});

test('التنفيذ يرفض عنصراً خارج المجلدات المسموحة حتى لو أُدرج في الخطة', async () => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-outside-'));
  const victim = path.join(outside, 'keep.txt');
  await fsp.writeFile(victim, 'keep');
  const forged = [{ id: 'temp', count: 1, bytes: 4, items: [{ path: victim, bytes: 4 }] }];
  const r = await executeClean(forged);
  assert.equal(fs.existsSync(victim), true, 'الملف الخارجي يجب أن يبقى');
  assert.match(r.results[0].errors[0], /خارج القائمة المسموحة/);
});

test('الروابط الرمزية داخل المؤقت لا تُتبع ولا تُحذف', async () => {
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-target-'));
  const real = path.join(outside, 'real.txt');
  await fsp.writeFile(real, 'real');
  const link = path.join(root, 'link.tmp');
  await fsp.symlink(real, link);
  const plan = await planClean(['temp']);
  const item = plan.find(c => c.id === 'temp').items.find(i => i.path === link);
  if (item) {
    const r = await executeClean([{ id: 'temp', items: [item] }]);
    assert.equal(r.results[0].removed, 0);
  }
  assert.equal(fs.readFileSync(real, 'utf8'), 'real');
});

test('فئة غير معروفة تُتجاهل ولا تُنفَّذ', async () => {
  const r = await executeClean([{ id: 'unknown', items: [{ path: '/etc/passwd', bytes: 1 }] }]);
  assert.deepEqual(r.results, []);
});
