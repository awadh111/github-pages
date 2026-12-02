/*
 * الكشف الإرشادي (heuristic): قواعد خاصة بنا تعمل على كل المنصات بدون مكتبات خارجية.
 * ليست بديلاً عن مضاد فيروسات حقيقي؛ لذلك كل نتيجة تُعرض مع سببها كي يقرّر المستخدم.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import os from 'node:os';
import { HASHES_FILE, writeFileAtomic } from '../config.js';
import { SKIP_DIRS, startupDirs, downloadsDir, tempDirs } from './paths.js';

export const HEURISTIC_VERSION = '1';

const EXEC_EXT = new Set(['.exe', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.jar', '.msi', '.com', '.pif', '.reg']);
const SCRIPT_EXT = new Set(['.bat', '.cmd', '.ps1', '.vbs', '.js', '.wsf', '.hta']);
const DECOY_EXT = /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|ps1|lnk|jar|hta|msi)$/i;
const ENCODED_PS = /(-enc(odedcommand)?\s|frombase64string|-w(indowstyle)?\s+hidden|iex\s*\(|invoke-expression|downloadstring)/i;
const MAX_HASH_SIZE = 25 * 1024 * 1024;
const MAX_READ = 64 * 1024;

const cmpCase = s => (process.platform === 'win32' ? s.toLowerCase() : s);
const isWithin = (file, dirs) => dirs.some(d => d && cmpCase(file).startsWith(cmpCase(path.resolve(d)) + path.sep));

/** يحلّل ملفاً واحداً ويعيد قائمة النتائج (فارغة إن كان نظيفاً في نظر القواعد) */
export async function analyzeFile(file, st, { badHashes } = {}) {
  const findings = [];
  const base = path.basename(file);
  const ext = path.extname(base).toLowerCase();
  const lower = base.toLowerCase();
  const inRisky = isWithin(file, [...tempDirs(), downloadsDir()]);
  const inStartup = isWithin(file, startupDirs());

  if (DECOY_EXT.test(base)) {
    findings.push({ rule: 'DOUBLE_EXTENSION', severity: 'high', reason: 'اسم الملف يخفي امتداداً تنفيذياً (مثل invoice.pdf.exe)' });
  }
  if (lower === 'autorun.inf') {
    findings.push({ rule: 'AUTORUN', severity: 'medium', reason: 'ملف autorun.inf يُستخدم عادة لتشغيل برامج تلقائياً من الأقراص والفلاشات' });
  }
  if (EXEC_EXT.has(ext) && inRisky) {
    findings.push({ rule: 'EXEC_IN_TEMP_OR_DOWNLOADS', severity: 'medium', reason: 'برنامج تنفيذي في مجلد مؤقت أو التنزيلات — تأكد من مصدره قبل تشغيله' });
  }
  if (inStartup && EXEC_EXT.has(ext)) {
    findings.push({ rule: 'STARTUP_PROGRAM', severity: 'low', reason: 'يبدأ تلقائياً مع تشغيل الجهاز — راجع هل تعرفه' });
  }
  if (inStartup && SCRIPT_EXT.has(ext) && st.size <= MAX_READ * 4) {
    const text = await fsp.readFile(file, 'utf8').catch(() => '');
    if (ENCODED_PS.test(text)) {
      findings.push({ rule: 'STARTUP_ENCODED_SCRIPT', severity: 'high', reason: 'سكربت في بدء التشغيل يحتوي على أوامر مشفّرة أو مخفية النافذة' });
    }
  }
  if (badHashes && badHashes.size && st.size <= MAX_HASH_SIZE && (EXEC_EXT.has(ext) || inRisky)) {
    const h = await sha256(file);
    if (h && badHashes.has(h)) findings.push({ rule: 'KNOWN_BAD_HASH', severity: 'high', reason: 'بصمة الملف موجودة في قائمة الهاشات المشبوهة التي استوردتها', sha256: h });
  }
  return findings;
}

export async function sha256(file) {
  try {
    const hash = crypto.createHash('sha256');
    const fh = await fsp.open(file, 'r');
    try {
      const buf = Buffer.alloc(1024 * 1024);
      let pos = 0;
      for (;;) {
        const { bytesRead } = await fh.read(buf, 0, buf.length, pos);
        if (!bytesRead) break;
        hash.update(buf.subarray(0, bytesRead));
        pos += bytesRead;
      }
    } finally { await fh.close(); }
    return hash.digest('hex');
  } catch { return null; }
}

/* ───────── قائمة الهاشات المشبوهة (يستوردها المستخدم من ملف نصي) ───────── */

export async function loadBadHashes() {
  try {
    const txt = await fsp.readFile(HASHES_FILE, 'utf8');
    return new Set(txt.split(/\r?\n/).map(s => s.trim().toLowerCase()).filter(s => /^[a-f0-9]{64}$/.test(s)));
  } catch { return new Set(); }
}

/** يضيف هاشات من نص (سطر لكل هاش، ويقبل تعليقات بـ #) ويعيد عدد ما أُضيف فعلاً */
export async function importBadHashes(text) {
  const current = await loadBadHashes();
  const before = current.size;
  for (const raw of String(text || '').split(/\r?\n/)) {
    const h = raw.split('#')[0].trim().toLowerCase().split(/\s+/)[0];
    if (/^[a-f0-9]{64}$/.test(h)) current.add(h);
  }
  await writeFileAtomic(HASHES_FILE, [...current].join('\n') + '\n', 0o600);
  return { total: current.size, added: current.size - before };
}

/* ───────── ملف hosts ───────── */

export async function checkHostsFile() {
  const file = process.platform === 'win32'
    ? path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts')
    : '/etc/hosts';
  const txt = await fsp.readFile(file, 'utf8').catch(() => null);
  if (txt === null) return { file, checked: false, entries: [] };
  const self = os.hostname().toLowerCase();
  const LOCAL_NAMES = new Set(['localhost', 'localhost.localdomain', 'broadcasthost', 'ip6-localhost', 'ip6-loopback', 'ip6-localnet', 'ip6-mcastprefix', 'ip6-allnodes', 'ip6-allrouters', 'ip6-allhosts', 'local', self]);
  const entries = [];
  for (const raw of txt.split(/\r?\n/)) {
    const line = raw.split('#')[0].trim();
    if (!line) continue;
    const [ip, ...names] = line.split(/\s+/);
    const loopback = ip === '127.0.0.1' || ip === '::1' || ip === '0.0.0.0' || ip === '255.255.255.255' || /^ff0|^fe80::1|^::$/i.test(ip);
    if (loopback && names.every(n => LOCAL_NAMES.has(n.toLowerCase()))) continue;
    entries.push(line);
  }
  return { file, checked: true, entries: entries.slice(0, 50) };
}

/* ───────── المرور على الملفات بشكل غير حاجب ───────── */

const SKIP_NAMES = new Set([...SKIP_DIRS]);

/**
 * مرور متكرر على مجلدات مع حدود للعمق وعدد الملفات، ويستسلم للحلقة بين كل ملف وآخر
 * (لكي تبقى الواجهة وطلبات الإلغاء مستجيبة).
 */
export async function* walkFiles(roots, { maxDepth = 8, maxFiles = 200000, signal } = {}) {
  let count = 0;
  async function* walk(dir, depth) {
    if (depth > maxDepth || signal?.aborted) return;
    let ents;
    try { ents = await fsp.readdir(dir, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      if (signal?.aborted || count >= maxFiles) return;
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (SKIP_NAMES.has(e.name.toLowerCase())) continue;
        yield* walk(p, depth + 1);
      } else if (e.isFile()) {
        count++;
        let st;
        try { st = await fsp.stat(p); } catch { continue; }
        yield { file: p, stat: st };
      }
    }
  }
  for (const r of roots) {
    try {
      const st = await fsp.stat(r);
      if (st.isFile()) { count++; yield { file: r, stat: st }; continue; }
    } catch { continue; }
    yield* walk(r, 0);
  }
}

