/*
 * العزل: نقل الملف المشبوه إلى مجلد خاص بخبت مع سجل (manifest) يتيح الاستعادة لاحقاً.
 * العزل لا يحذف شيئاً؛ الحذف النهائي له مسار منفصل ويحتاج معاينة.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { QUARANTINE_DIR, writeFileAtomic } from '../config.js';
import { sha256 } from './heuristics.js';

const MANIFEST = path.join(QUARANTINE_DIR, 'manifest.json');

// قفل بسيط داخل العملية: يمنع تعديل السجل من طلبين متوازيين
let chain = Promise.resolve();
const locked = fn => (chain = chain.then(fn, fn));

async function readManifest() {
  try { return JSON.parse(await fsp.readFile(MANIFEST, 'utf8')); }
  catch { return []; }
}

async function writeManifest(items) {
  await writeFileAtomic(MANIFEST, JSON.stringify(items, null, 2), 0o600);
}

export async function listQuarantine() {
  return locked(readManifest);
}

async function moveFile(from, to) {
  try { await fsp.rename(from, to); }
  catch (e) {
    if (e.code !== 'EXDEV') throw e;
    // أقراص مختلفة: نسخ ثم حذف الأصل
    await fsp.copyFile(from, to);
    await fsp.unlink(from);
  }
}

/** يعزل ملفاً عادياً (لا مجلداً ولا رابطاً رمزياً) */
export function quarantineFile(file, meta = {}) {
  return locked(async () => {
    const st = await fsp.lstat(file);
    if (!st.isFile()) throw new Error('يمكن عزل الملفات العادية فقط');
    await fsp.mkdir(QUARANTINE_DIR, { recursive: true, mode: 0o700 });
    const id = crypto.randomBytes(8).toString('hex');
    const storedName = id + '.bin';
    const hash = await sha256(file);
    await moveFile(file, path.join(QUARANTINE_DIR, storedName));
    await fsp.chmod(path.join(QUARANTINE_DIR, storedName), 0o600).catch(() => {});
    const items = await readManifest();
    const item = {
      id, storedName, originalPath: file, size: st.size, sha256: hash,
      threat: meta.threat || '', engine: meta.engine || '', rule: meta.rule || '',
      quarantinedAt: new Date().toISOString()
    };
    items.push(item);
    await writeManifest(items);
    return item;
  });
}

/** يعيد الملف إلى مكانه الأصلي (أو بجانبه بالاسم نفسه مع لاحقة إن كان المكان مشغولاً) */
export function restoreQuarantined(id) {
  return locked(async () => {
    const items = await readManifest();
    const item = items.find(i => i.id === id);
    if (!item) throw new Error('العنصر غير موجود في العزل');
    const stored = path.join(QUARANTINE_DIR, item.storedName);
    let target = item.originalPath;
    const exists = await fsp.access(target).then(() => true, () => false);
    if (exists) {
      const ext = path.extname(target);
      target = path.join(path.dirname(target), path.basename(target, ext) + ' (مستعاد)' + ext);
    }
    await fsp.mkdir(path.dirname(target), { recursive: true });
    await moveFile(stored, target);
    await writeManifest(items.filter(i => i.id !== id));
    return { restoredTo: target };
  });
}

/** حذف نهائي لعنصر معزول (يُستدعى فقط بعد معاينة مؤكدة من الخدمة) */
export function purgeQuarantined(id) {
  return locked(async () => {
    const items = await readManifest();
    const item = items.find(i => i.id === id);
    if (!item) throw new Error('العنصر غير موجود في العزل');
    await fsp.unlink(path.join(QUARANTINE_DIR, item.storedName)).catch(() => {});
    await writeManifest(items.filter(i => i.id !== id));
    return { purged: id };
  });
}
