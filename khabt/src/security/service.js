/*
 * خدمة الحماية: تنسّق الفحص والكشف والإجراءات والتنظيف وتعرض الحالة.
 * كل عملية حذف أو عزل تمر بالمعاينة (preview.js) ثم تُسجَّل (audit.js).
 */
import fsp from 'node:fs/promises';
import crypto from 'node:crypto';
import os from 'node:os';
import { VERSION } from '../config.js';
import { scanTargets, validFolder } from './paths.js';
import { walkFiles, analyzeFile, loadBadHashes, importBadHashes, checkHostsFile, HEURISTIC_VERSION } from './heuristics.js';
import { defender } from './engines/defender.js';
import { clamav } from './engines/clamav.js';
import { quarantineFile, listQuarantine, restoreQuarantined, purgeQuarantined } from './quarantine.js';
import { cleanCategories, planClean, executeClean } from './cleaner.js';
import { createPreview, takePreview } from './preview.js';
import { audit, readAudit } from './audit.js';

const IS_WIN = process.platform === 'win32';
const RULE_LABEL = {
  DOUBLE_EXTENSION: 'اسم ملف مخادع (امتداد مزدوج)',
  EXEC_IN_TEMP_OR_DOWNLOADS: 'برنامج تنفيذي في مجلد مؤقت',
  STARTUP_PROGRAM: 'يبدأ مع تشغيل الجهاز',
  STARTUP_ENCODED_SCRIPT: 'سكربت بدء تشغيل مشبوه',
  AUTORUN: 'ملف autorun',
  KNOWN_BAD_HASH: 'بصمة مطابقة لقائمة المشبوهات'
};

const ENGINE_NAME = { heuristic: 'فحص إرشادي', defender: 'Microsoft Defender', clamav: 'ClamAV' };

const job = { current: null, last: null };
let threats = new Map();      // id → تهديد من آخر فحص
const dismissed = new Set();  // تهديدات قرّر المستخدم تجاهلها
let defenderCache = { at: 0, value: null };

const hid = (...parts) => crypto.createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 20);

function publicJob(j) {
  if (!j) return null;
  return {
    id: j.id, kind: j.kind, status: j.status, startedAt: j.startedAt, finishedAt: j.finishedAt || null,
    progress: { ...j.progress }, engines: j.engines, errors: j.errors.slice(-10)
  };
}

/* ───────── الحالة ───────── */

async function defenderInfo() {
  if (Date.now() - defenderCache.at < 60_000 && defenderCache.value) return defenderCache.value;
  const avail = await defender.available();
  let st = null;
  if (avail.available) st = await defender.status().catch(e => ({ error: e.message }));
  defenderCache = { at: Date.now(), value: { avail, st } };
  return defenderCache.value;
}

export async function status() {
  const d = await defenderInfo();
  const c = await clamav.available();
  const hosts = await checkHostsFile();
  const hashes = await loadBadHashes();
  const quarantine = await listQuarantine();
  const realtime = d.avail.available && d.st && !d.st.error
    ? { supported: true, enabled: d.st.realtime, note: d.st.realtime ? 'الحماية اللحظية تعمل (Microsoft Defender)' : 'الحماية اللحظية مُعطّلة — فعّلها من أمن ويندوز' }
    : { supported: false, enabled: null, note: IS_WIN ? 'Microsoft Defender غير متاح' : 'الحماية اللحظية تحتاج ClamAV مع خدمة clamd (غير مُفعّلة في خبت)' };
  return {
    version: VERSION, platform: process.platform, host: os.hostname(), heuristicsVersion: HEURISTIC_VERSION,
    realtime,
    engines: {
      defender: d.avail.available
        ? { available: true, enabled: d.st?.enabled ?? null, realtime: d.st?.realtime ?? null, signatureVersion: d.st?.signatureVersion || '', signatureUpdated: d.st?.signatureUpdated || null, quickScanEnd: d.st?.quickScanEnd || null, fullScanEnd: d.st?.fullScanEnd || null, error: d.st?.error || '' }
        : { available: false, reason: d.avail.reason },
      clamav: c.available ? { available: true, version: c.version } : { available: false, reason: c.reason }
    },
    hosts: { checked: hosts.checked, file: hosts.file, customEntries: hosts.entries },
    badHashes: hashes.size,
    quarantine: quarantine.length,
    threats: currentThreats().length,
    lastScan: job.last,
    scan: publicJob(job.current)
  };
}

/* ───────── الفحص ───────── */

export async function startScan({ kind, path: customPath }) {
  if (job.current?.status === 'running') throw new Error('هناك فحص قيد التشغيل بالفعل');
  let folder = null;
  if (kind === 'custom') folder = await validFolder(customPath);
  const targets = scanTargets(kind, folder);
  const controller = new AbortController();
  const current = {
    id: crypto.randomBytes(6).toString('hex'), kind, status: 'running', startedAt: new Date().toISOString(),
    targets, controller, engines: {}, errors: [],
    progress: { phase: 'preparing', scanned: 0, found: 0, currentPath: '', index: 0, total: targets.length }
  };
  job.current = current;
  threats = new Map();
  audit('scan.start', { kind, targets: targets.length });
  runScan(current).catch(e => {
    current.status = 'error';
    current.errors.push(String(e.message || e));
    current.finishedAt = new Date().toISOString();
  });
  return publicJob(current);
}

export function cancelScan() {
  if (job.current?.status !== 'running') return { cancelled: false };
  job.current.controller.abort();
  return { cancelled: true };
}

/** كل نتيجة تُخزَّن بمعرّفها، وتنتمي إلى مجموعة هي الملف نفسه (ملف واحد قد يُعلَّم بأكثر من قاعدة) */
function addThreat(t) {
  const id = hid(t.engine, t.threat, t.file);
  if (!threats.has(id)) threats.set(id, { ...t, id, groupId: hid('file', t.file) });
  return id;
}

async function runScan(current) {
  const { signal } = current.controller;
  const p = current.progress;
  const d = await defender.available();
  const c = await clamav.available();
  current.engines = {
    defender: d.available ? 'متاح' : d.reason,
    clamav: c.available ? 'متاح' : c.reason
  };

  // 1) الكشف الإرشادي على الملفات
  p.phase = 'heuristic';
  const badHashes = await loadBadHashes();
  for await (const { file, stat } of walkFiles(current.targets, { signal })) {
    if (signal.aborted) break;
    p.scanned++;
    p.currentPath = file;
    const findings = await analyzeFile(file, stat, { badHashes });
    for (const f of findings) {
      p.found++;
      addThreat({
        file, threat: RULE_LABEL[f.rule] || f.rule, rule: f.rule, engine: 'heuristic', severity: f.severity,
        reason: f.reason, size: stat.size, detectedAt: new Date().toISOString()
      });
    }
    if (p.scanned % 250 === 0) await new Promise(r => setImmediate(r));
  }

  // 2) المحركات الحقيقية
  p.phase = 'engines';
  if (!signal.aborted && d.available) {
    const r = await defender.scan(current.targets, { signal, onProgress: x => Object.assign(p, { index: x.index, total: x.total, currentPath: x.path }) });
    for (const t of r.threats) addThreat({ ...t, file: t.file, engine: 'defender', severity: 'high', reason: 'كشفه Microsoft Defender', rule: '' });
    current.errors.push(...r.errors);
  }
  if (!signal.aborted && c.available) {
    const r = await clamav.scan(current.targets, { signal, onProgress: x => Object.assign(p, { index: x.index, total: x.total, currentPath: x.path }) });
    for (const t of r.threats) addThreat({ ...t, engine: 'clamav', severity: 'high', reason: 'كشفه ClamAV', rule: '' });
    current.errors.push(...r.errors);
  }

  // 3) ملف hosts (للعرض فقط، لا يُعزل ولا يُحذف)
  const hosts = await checkHostsFile();
  if (hosts.checked && hosts.entries.length) {
    addThreat({ file: hosts.file, threat: 'إدخالات مخصّصة في ملف hosts', rule: 'HOSTS', engine: 'heuristic', severity: 'low', reason: `يحتوي على ${hosts.entries.length} سطراً غير افتراضي — راجعه إن لم تكن قد أضفته بنفسك`, actionable: false, size: null });
  }

  current.status = signal.aborted ? 'cancelled' : 'done';
  current.finishedAt = new Date().toISOString();
  p.phase = 'done';
  const list = [...threats.values()];
  job.last = {
    kind: current.kind, finishedAt: current.finishedAt, scanned: p.scanned,
    threats: list.length, engines: current.engines, status: current.status
  };
  await audit('scan.finish', { kind: current.kind, status: current.status, scanned: p.scanned, threats: list.length });
}

export function currentThreats() {
  const groups = new Map();
  for (const t of threats.values()) {
    if (dismissed.has(t.groupId)) continue;
    const g = groups.get(t.groupId) || { id: t.groupId, file: t.file, severity: 'low', threat: '', reasons: [], engines: [], actionable: t.actionable !== false, size: t.size ?? null, detectedAt: t.detectedAt || null };
    const rank = { high: 0, medium: 1, low: 2 };
    if (rank[t.severity] < rank[g.severity] || !g.threat) { g.severity = t.severity; g.threat = t.threat; }
    if (t.reason && !g.reasons.includes(t.reason)) g.reasons.push(t.reason);
    const eng = ENGINE_NAME[t.engine] || t.engine;
    if (!g.engines.includes(eng)) g.engines.push(eng);
    g.actionable = g.actionable && t.actionable !== false;
    groups.set(t.groupId, g);
  }
  const rank = { high: 0, medium: 1, low: 2 };
  return [...groups.values()].sort((a, b) => rank[a.severity] - rank[b.severity]);
}

/* ───────── إجراءات التهديدات (عزل/حذف بعد معاينة) ───────── */

export async function previewThreatAction({ ids, action }) {
  if (!['quarantine', 'delete'].includes(action)) throw new Error('إجراء غير معروف');
  const wanted = new Set((ids || []).map(String));
  const seen = new Map();
  for (const t of threats.values()) {
    if (!wanted.has(t.groupId) || dismissed.has(t.groupId) || t.actionable === false) continue;
    if (!seen.has(t.file)) seen.set(t.file, { file: t.file, threat: t.threat, engine: t.engine, rule: t.rule || '', size: t.size || 0, groupId: t.groupId });
  }
  const items = [...seen.values()];
  if (!items.length) throw new Error('لا توجد تهديدات قابلة للإجراء في القائمة');
  const preview = createPreview('threats', { action, items });
  return {
    previewId: preview.id, expiresAt: preview.expiresAt, action,
    count: items.length, items: items.map(i => ({ file: i.file, threat: i.threat }))
  };
}

export async function applyThreatAction(previewId) {
  const { action, items } = takePreview(previewId, 'threats');
  const results = [];
  for (const it of items) {
    try {
      const st = await fsp.lstat(it.file);
      if (!st.isFile()) throw new Error('ليس ملفاً عادياً');
      if (action === 'quarantine') {
        await quarantineFile(it.file, { threat: it.threat, engine: it.engine, rule: it.rule });
      } else {
        await fsp.unlink(it.file);
      }
      for (const [id, t] of threats) if (t.file === it.file) threats.delete(id);
      results.push({ file: it.file, ok: true });
      await audit('threat.' + action, { file: it.file, threat: it.threat, engine: it.engine });
    } catch (e) {
      const msg = e.code === 'ENOENT' ? 'الملف لم يعد موجوداً' : (['EBUSY', 'EPERM', 'EACCES'].includes(e.code) ? 'الملف مستخدم أو لا توجد صلاحية' : e.message);
      results.push({ file: it.file, ok: false, error: msg });
      await audit('threat.' + action + '.failed', { file: it.file, error: msg });
    }
  }
  return { action, results, done: results.filter(r => r.ok).length };
}

/* ───────── العزل ───────── */

export async function quarantineView() {
  const items = await listQuarantine();
  return items.map(i => ({ id: i.id, originalPath: i.originalPath, size: i.size, threat: i.threat, engine: i.engine, sha256: i.sha256, quarantinedAt: i.quarantinedAt }));
}

export async function restoreItem(id) {
  const r = await restoreQuarantined(String(id));
  await audit('quarantine.restore', { id, to: r.restoredTo });
  return r;
}

export async function previewPurge(ids) {
  const items = await listQuarantine();
  const picked = items.filter(i => (ids || []).includes(i.id)).map(i => ({ id: i.id, originalPath: i.originalPath, size: i.size }));
  if (!picked.length) throw new Error('لا توجد عناصر محددة في العزل');
  const preview = createPreview('purge', { items: picked });
  return { previewId: preview.id, expiresAt: preview.expiresAt, count: picked.length, items: picked.map(i => ({ originalPath: i.originalPath })) };
}

export async function applyPurge(previewId) {
  const { items } = takePreview(previewId, 'purge');
  const results = [];
  for (const it of items) {
    await purgeQuarantined(it.id).then(() => results.push({ id: it.id, ok: true }), e => results.push({ id: it.id, ok: false, error: e.message }));
    await audit('quarantine.purge', { id: it.id, originalPath: it.originalPath });
  }
  return { results, done: results.filter(r => r.ok).length };
}

/* ───────── التنظيف ───────── */

export function cleanCategoryList() {
  return cleanCategories().map(c => ({ id: c.id, title: c.title, desc: c.desc, native: c.kind === 'recycle' && IS_WIN }));
}

export async function previewClean(categoryIds) {
  const valid = new Set(cleanCategories().map(c => c.id));
  const ids = (categoryIds || []).filter(id => valid.has(id));
  if (!ids.length) throw new Error('اختر فئة واحدة على الأقل للتنظيف');
  const plan = await planClean(ids);
  const preview = createPreview('clean', { plan });
  const totalBytes = plan.reduce((a, c) => a + c.bytes, 0);
  return {
    previewId: preview.id, expiresAt: preview.expiresAt, totalBytes,
    categories: plan.map(c => ({ id: c.id, title: c.title, count: c.count, bytes: c.bytes, warnings: c.warnings, needsAdmin: Boolean(c.needsAdmin), native: Boolean(c.native) }))
  };
}

export async function applyClean(previewId) {
  const { plan } = takePreview(previewId, 'clean');
  const r = await executeClean(plan);
  await audit('clean.apply', { categories: plan.map(p => p.id), freedBytes: r.freedBytes, failed: r.results.reduce((a, x) => a + (x.failed || 0), 0) });
  return r;
}

/* ───────── التحديث وقائمة الهاشات والسجل ───────── */

export async function updateSignatures() {
  const out = [];
  if ((await defender.available()).available) out.push({ engine: 'Microsoft Defender', ...(await defender.update()) });
  if ((await clamav.available()).available) out.push({ engine: 'ClamAV', ...(await clamav.update()) });
  if (!out.length) out.push({ engine: '—', ok: false, message: 'لا يوجد محرك فحص متاح لتحديثه' });
  defenderCache = { at: 0, value: null };
  await audit('signatures.update', { results: out.map(o => ({ engine: o.engine, ok: o.ok })) });
  return out;
}

export async function importHashes(text) {
  const r = await importBadHashes(text);
  await audit('hashes.import', { added: r.added, total: r.total });
  return r;
}

export async function auditLog(limit) {
  return readAudit(Math.min(Number(limit) || 100, 500));
}
