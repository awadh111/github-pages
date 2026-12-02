/*
 * التنظيف: فئات محددة مسبقاً فقط (ملفات مؤقتة، ذاكرة المتصفح، المصغّرات، سلة المحذوفات).
 * لا يلمس أبداً المستندات أو سطح المكتب أو التنزيلات أو أي مجلد آخر للمستخدم.
 * كل حذف يمر بمعاينة: الخدمة تحسب الأحجام أولاً، ثم تحذف فقط العناصر التي عُرضت على المستخدم.
 */
import fsp from 'node:fs/promises';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { runProgram } from './exec.js';
import { tempDirs } from './paths.js';

const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';
const HOME = os.homedir();
const LOCAL = IS_WIN ? (process.env.LOCALAPPDATA || path.join(HOME, 'AppData', 'Local')) : null;
const ENTRY_LIMIT = 200000;

/**
 * الفئات. كل فئة لها مجلدات (dirs): يُنظَّف محتوى كل مجلد دون حذف المجلد نفسه.
 * `filter` يحدد العناصر التي تُعرض (مثلاً ملفات thumbcache فقط).
 * `kind: 'recycle'` تعني سلة المحذوفات، ولها معالجة خاصة.
 */
export function cleanCategories() {
  const cats = [];
  cats.push({
    id: 'temp', title: 'الملفات المؤقتة', desc: 'ملفات يتركها التطبيقات والتثبيتات، وآمنة للحذف',
    dirs: tempDirs().map(d => ({ path: d, needsAdmin: IS_WIN && !d.startsWith(os.tmpdir()) })), kind: 'items'
  });
  if (IS_WIN) {
    cats.push({
      id: 'browser', title: 'ذاكرة المتصفحات', desc: 'Chrome وEdge: ملفات الصفحات المحفوظة مؤقتاً',
      dirs: [
        path.join(LOCAL, 'Google', 'Chrome', 'User Data', 'Default', 'Cache'),
        path.join(LOCAL, 'Google', 'Chrome', 'User Data', 'Default', 'Code Cache'),
        path.join(LOCAL, 'Microsoft', 'Edge', 'User Data', 'Default', 'Cache'),
        path.join(LOCAL, 'Microsoft', 'Edge', 'User Data', 'Default', 'Code Cache')
      ].map(p => ({ path: p })), kind: 'items'
    });
    cats.push({
      id: 'thumbs', title: 'الصور المصغّرة', desc: 'ملفات thumbcache التي ينشئها مستكشف الملفات',
      dirs: [{ path: path.join(LOCAL, 'Microsoft', 'Windows', 'Explorer') }], filter: /^thumbcache_.*\.db$/i, kind: 'items'
    });
    cats.push({
      id: 'winupdate', title: 'تحديثات ويندوز المنزّلة', desc: 'ملفات تحديثات سبق تثبيتها (يحتاج صلاحيات مدير)',
      dirs: [{ path: path.join(process.env.SystemRoot || 'C:\\Windows', 'SoftwareDistribution', 'Download'), needsAdmin: true }], kind: 'items'
    });
    cats.push({ id: 'recycle', title: 'سلة المحذوفات', desc: 'تفريغ سلة المحذوفات بالكامل', dirs: [], kind: 'recycle' });
  } else if (IS_MAC) {
    cats.push({
      id: 'browser', title: 'ذاكرة المتصفحات', desc: 'Chrome: ملفات الصفحات المحفوظة مؤقتاً',
      dirs: [path.join(HOME, 'Library', 'Caches', 'Google', 'Chrome', 'Default', 'Cache')].map(p => ({ path: p })), kind: 'items'
    });
    cats.push({ id: 'recycle', title: 'سلة المحذوفات', desc: 'تفريغ مجلد المحذوفات', dirs: [{ path: path.join(HOME, '.Trash') }], kind: 'items' });
  } else {
    const cache = path.join(HOME, '.cache');
    cats.push({
      id: 'browser', title: 'ذاكرة المتصفحات', desc: 'Chrome/Chromium/Firefox: ملفات الصفحات المحفوظة مؤقتاً',
      dirs: [
        path.join(cache, 'google-chrome', 'Default', 'Cache'),
        path.join(cache, 'chromium', 'Default', 'Cache'),
        ...firefoxCacheDirs(path.join(cache, 'mozilla', 'firefox'))
      ].map(p => ({ path: p })), kind: 'items'
    });
    cats.push({
      id: 'thumbs', title: 'الصور المصغّرة', desc: 'ذاكرة معاينات الصور في الملفات',
      dirs: [{ path: path.join(cache, 'thumbnails') }], kind: 'items'
    });
    cats.push({
      id: 'recycle', title: 'سلة المحذوفات', desc: 'تفريغ سلة المحذوفات',
      dirs: [{ path: path.join(HOME, '.local', 'share', 'Trash', 'files') }, { path: path.join(HOME, '.local', 'share', 'Trash', 'info') }],
      kind: 'items'
    });
  }
  return cats;
}

/** مجلدات cache2 لكل ملف تعريف في Firefox */
function firefoxCacheDirs(root) {
  try {
    return readdirSync(root, { withFileTypes: true })
      .filter(e => e.isDirectory())
      .map(e => path.join(root, e.name, 'cache2'));
  } catch { return []; }
}

/** مجموع أحجام مجلد (يتوقف عند حد العناصر) */
async function sizeOf(p, budget) {
  let total = 0;
  const stack = [p];
  while (stack.length) {
    if (budget.count++ > ENTRY_LIMIT) return { bytes: total, partial: true };
    const cur = stack.pop();
    let st;
    try { st = await fsp.lstat(cur); } catch { continue; }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      const ents = await fsp.readdir(cur).catch(() => []);
      for (const e of ents) stack.push(path.join(cur, e));
    } else total += st.size;
  }
  return { bytes: total, partial: false };
}

/** يعدّ العناصر القابلة للحذف في فئة من نوع items، ويرصد ما لا نملك صلاحية حذفه */
async function scanItems(cat) {
  const items = [];
  const warnings = [];
  for (const dir of cat.dirs) {
    const st = await fsp.stat(dir.path).catch(() => null);
    if (!st || !st.isDirectory()) continue;
    const ents = await fsp.readdir(dir.path).catch(err => { warnings.push(`${dir.path}: ${err.code === 'EPERM' || err.code === 'EACCES' ? 'لا توجد صلاحية' : err.code}`); return null; });
    if (!ents) continue;
    for (const name of ents) {
      if (cat.filter && !cat.filter.test(name)) continue;
      const p = path.join(dir.path, name);
      const budget = { count: 0 };
      const s = await sizeOf(p, budget);
      items.push({ path: p, bytes: s.bytes, partial: s.partial, dir: dir.path });
    }
  }
  return { items, warnings };
}

async function recycleInfo() {
  if (IS_WIN) {
    const r = await runProgram('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
      "$ProgressPreference='SilentlyContinue'; $i=(New-Object -ComObject Shell.Application).Namespace(0xA).Items(); $n=@($i).Count; $b=(@($i) | ForEach-Object { [int64]$_.Size } | Measure-Object -Sum).Sum; [pscustomobject]@{count=$n; bytes=[int64]$b} | ConvertTo-Json -Compress"],
      { timeout: 30000 });
    try { const j = JSON.parse(r.stdout.trim() || '{}'); return { count: j.count || 0, bytes: j.bytes || 0 }; }
    catch { return { count: 0, bytes: 0 }; }
  }
  return null;
}

/** معاينة: تحسب ما سيُحذف لكل فئة دون حذف أي شيء */
export async function planClean(categoryIds) {
  const wanted = new Set(categoryIds);
  const result = [];
  for (const cat of cleanCategories()) {
    if (!wanted.has(cat.id)) continue;
    if (cat.kind === 'recycle' && IS_WIN) {
      const info = await recycleInfo();
      result.push({ id: cat.id, title: cat.title, desc: cat.desc, count: info.count, bytes: info.bytes, items: [], warnings: [], native: true });
      continue;
    }
    const { items, warnings } = await scanItems(cat);
    const bytes = items.reduce((a, i) => a + i.bytes, 0);
    const adminNeeded = cat.dirs.some(d => d.needsAdmin);
    result.push({
      id: cat.id, title: cat.title, desc: cat.desc, count: items.length, bytes,
      items: items.map(i => ({ path: i.path, bytes: i.bytes, dir: i.dir })),
      warnings,
      needsAdmin: adminNeeded
    });
  }
  return result;
}

/**
 * يحذف عنصراً واحداً بعد التحقق: يجب أن يكون مباشرة داخل مجلد من مجلدات الفئة المسموحة
 * (بعد حل الروابط الرمزية للمجلد نفسه)، وألا يكون رابطاً رمزياً.
 */
async function removeItem(item, allowedDirs) {
  const st = await fsp.lstat(item.path).catch(() => null);
  if (!st) return { path: item.path, ok: true, bytes: 0 };
  if (st.isSymbolicLink()) return { path: item.path, ok: false, error: 'رابط رمزي — تم تجاهله' };
  const parent = path.dirname(item.path);
  let allowed = false;
  for (const d of allowedDirs) {
    const real = await fsp.realpath(d).catch(() => null);
    if (parent === path.resolve(d) || (real && parent === real)) { allowed = true; break; }
  }
  if (!allowed) return { path: item.path, ok: false, error: 'خارج القائمة المسموحة' };
  try {
    await fsp.rm(item.path, { recursive: true, force: true });
    return { path: item.path, ok: true, bytes: item.bytes || 0 };
  } catch (e) {
    return { path: item.path, ok: false, error: ['EBUSY', 'EPERM', 'EACCES'].includes(e.code) ? 'الملف مستخدم أو لا توجد صلاحية' : (e.code || 'خطأ') };
  }
}

/** ينفّذ التنظيف لعناصر معاينة محددة فقط */
export async function executeClean(plan) {
  const cats = cleanCategories();
  const freed = { bytes: 0 };
  const results = [];
  for (const entry of plan) {
    const cat = cats.find(c => c.id === entry.id);
    if (!cat) continue;
    if (cat.kind === 'recycle' && IS_WIN) {
      const r = await runProgram('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '$ProgressPreference="SilentlyContinue"; Clear-RecycleBin -Force -ErrorAction SilentlyContinue; exit 0'], { timeout: 120000 });
      results.push({ id: cat.id, ok: r.code === 0, removed: entry.count || 0, failed: 0, bytes: entry.bytes || 0 });
      if (r.code === 0) freed.bytes += entry.bytes || 0;
      continue;
    }
    const allowed = cat.dirs.map(d => d.path);
    let removed = 0, failed = 0, bytes = 0;
    const errors = [];
    for (const item of entry.items || []) {
      const r = await removeItem(item, allowed);
      if (r.ok) { removed++; bytes += r.bytes || 0; }
      else { failed++; if (errors.length < 10) errors.push(`${path.basename(item.path)}: ${r.error}`); }
    }
    freed.bytes += bytes;
    results.push({ id: cat.id, ok: failed === 0, removed, failed, bytes, errors });
  }
  return { results, freedBytes: freed.bytes };
}
