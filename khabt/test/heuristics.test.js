import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

// يجب ضبط مجلد البيانات قبل استيراد الوحدات (المسارات تُحسب عند الاستيراد)
process.env.KHABT_DATA = fs.mkdtempSync(path.join(os.tmpdir(), 'khabt-data-'));
const { analyzeFile, sha256, importBadHashes, walkFiles, checkHostsFile } = await import('../src/security/heuristics.js');

const tmp = () => fsp.mkdtemp(path.join(os.tmpdir(), 'khabt-h-'));

test('الامتداد المزدوج يُكتشف كخطر عالٍ', async () => {
  const d = await tmp();
  const f = path.join(d, 'invoice.pdf.exe');
  await fsp.writeFile(f, 'MZ');
  const r = await analyzeFile(f, await fsp.stat(f));
  assert.ok(r.some(x => x.rule === 'DOUBLE_EXTENSION' && x.severity === 'high'));
});

test('ملف عادي بلا امتداد مزدوج لا يُعلَّم', async () => {
  const d = await tmp();
  const f = path.join(d, 'report.pdf');
  await fsp.writeFile(f, '%PDF');
  const r = await analyzeFile(f, await fsp.stat(f));
  assert.equal(r.length, 0);
});

test('الهاش المطابق للقائمة يُكتشف، وغيره لا', async () => {
  const d = await tmp();
  const f = path.join(d, 'tool.exe');
  await fsp.writeFile(f, 'hello');
  const h = await sha256(f);
  const st = await fsp.stat(f);
  assert.equal((await analyzeFile(f, st, { badHashes: new Set([h]) })).some(x => x.rule === 'KNOWN_BAD_HASH'), true);
  assert.equal((await analyzeFile(f, st, { badHashes: new Set(['0'.repeat(64)]) })).some(x => x.rule === 'KNOWN_BAD_HASH'), false);
});

test('sha256 يعطي القيمة المعيارية لنص معروف', async () => {
  const d = await tmp();
  const f = path.join(d, 'abc.txt');
  await fsp.writeFile(f, 'abc');
  assert.equal(await sha256(f), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('importBadHashes يقبل الهاشات الصحيحة فقط ويتجاهل التعليقات', async () => {
  const good = 'a'.repeat(64);
  const r = await importBadHashes(`${good}  # حقيقي\nnot-a-hash\n${'B'.repeat(64)}\n`);
  assert.equal(r.total, 2);
  assert.equal(r.added, 2);
});

test('walkFiles يتخطى node_modules ويحترم حد الملفات', async () => {
  const d = await tmp();
  await fsp.mkdir(path.join(d, 'node_modules'));
  await fsp.writeFile(path.join(d, 'node_modules', 'x.js'), '');
  await fsp.writeFile(path.join(d, 'a.txt'), '');
  await fsp.writeFile(path.join(d, 'b.txt'), '');
  const seen = [];
  for await (const e of walkFiles([d], { maxFiles: 10 })) seen.push(path.basename(e.file));
  assert.deepEqual(seen.sort(), ['a.txt', 'b.txt']);
});

test('checkHostsFile يعيد نتيجة بنيوية صحيحة', async () => {
  const r = await checkHostsFile();
  assert.equal(typeof r.checked, 'boolean');
  assert.ok(Array.isArray(r.entries));
});
