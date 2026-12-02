/*
 * الربط مع الجهاز: اكتشاف التطبيقات وتشغيلها، فتح الروابط، الحافظة، معلومات النظام،
 * وقراءة الملفات داخل المجلدات التي يسمح بها المستخدم فقط (قراءة فقط).
 * لا يُنفَّذ أي أمر عشوائي: التطبيقات تُشغَّل فقط من القائمة المكتشفة على الجهاز.
 */
import fsp from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import { runProgram } from '../security/exec.js';

const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';

/** تشغيل تطبيق واجهة بدون انتظاره: لا نقتل البرنامج ولا ننتظر إغلاقه */
function launchDetached(cmd, args) {
  return new Promise(resolve => {
    try {
      const child = spawn(cmd, args, { detached: true, stdio: 'ignore', windowsHide: true, shell: false });
      child.once('error', e => resolve({ ok: false, error: e.code || 'error' }));
      child.once('spawn', () => { child.unref(); resolve({ ok: true }); });
    } catch (e) { resolve({ ok: false, error: e.code || 'error' }); }
  });
}

const TTL = 10 * 60 * 1000;
let cache = { at: 0, list: [] };
let loading = null;

/** تطبيع العربية للبحث: يحذف التشكيل ويوحّد الألف والتاء المربوطة والياء */
export function norm(s) {
  return String(s || '').toLowerCase()
    .replace(/[\u064B-\u0652\u0640]/g, '')
    .replace(/[إأآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي')
    .replace(/\s+/g, ' ').trim();
}

const ALIASES = {
  'الحاسبه': 'calculator', 'حاسبه': 'calculator', 'المفكره': 'notepad', 'مفكره': 'notepad',
  'المتصفح': 'edge', 'كروم': 'chrome', 'جوجل كروم': 'chrome', 'الاعدادات': 'settings', 'اعدادات': 'settings',
  'مستكشف الملفات': 'file explorer', 'الملفات': 'file explorer', 'وورد': 'word', 'اكسل': 'excel',
  'باوربوينت': 'powerpoint', 'بوربوينت': 'powerpoint', 'واتساب': 'whatsapp', 'واتس اب': 'whatsapp',
  'تلغرام': 'telegram', 'تيليجرام': 'telegram', 'سبوتيفاي': 'spotify', 'زوم': 'zoom', 'الرسام': 'paint',
  'موجه الاوامر': 'terminal', 'فيجوال ستوديو كود': 'visual studio code', 'في اس كود': 'visual studio code',
  'vs code': 'visual studio code', 'vscode': 'visual studio code', 'ديسكورد': 'discord', 'اداره المهام': 'task manager',
  'لوحه التحكم': 'control panel', 'الطرفيه': 'terminal'
};

const HIDE = /uninstall|إلغاء التثبيت|readme|release notes|help|documentation|website|manual|license/i;

async function walkShortcuts(dir, depth, out) {
  if (depth > 4) return;
  const ents = await fsp.readdir(dir, { withFileTypes: true }).catch(() => []);
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) await walkShortcuts(p, depth + 1, out);
    else if (/\.(lnk|url|appref-ms)$/i.test(e.name) && !HIDE.test(e.name)) {
      out.push({ id: 'l:' + p, name: e.name.replace(/\.(lnk|url|appref-ms)$/i, ''), kind: 'desktop', launch: { cmd: 'explorer.exe', args: [p] } });
    }
  }
}

async function windowsApps() {
  const ps = '$ProgressPreference="SilentlyContinue"; [Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-StartApps | Select-Object Name,AppID | ConvertTo-Json -Compress';
  const [r, shortcuts] = await Promise.all([
    runProgram('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', ps], { timeout: 25000 }),
    (async () => {
      const out = [];
      const roots = [
        path.join(process.env.ProgramData || 'C:\\ProgramData', 'Microsoft', 'Windows', 'Start Menu', 'Programs'),
        path.join(process.env.APPDATA || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs'),
        path.join(os.homedir(), 'Desktop')
      ];
      for (const r0 of roots) if (path.isAbsolute(r0)) await walkShortcuts(r0, 0, out);
      return out;
    })()
  ]);
  const out = [];
  try {
    let j = JSON.parse(r.stdout.replace(/^\uFEFF/, '').trim() || '[]');
    if (!Array.isArray(j)) j = [j];
    for (const a of j) {
      if (!a?.Name || !a?.AppID || HIDE.test(a.Name)) continue;
      out.push({ id: 'w:' + a.AppID, name: a.Name, kind: /!/.test(a.AppID) ? 'store' : 'desktop', launch: { cmd: 'explorer.exe', args: ['shell:AppsFolder\\' + a.AppID] } });
    }
  } catch { /* Get-StartApps غير متاح — نعتمد الاختصارات */ }
  const builtins = [
    { id: 'b:calc', name: 'Calculator', alt: 'الحاسبة', kind: 'system', launch: { cmd: 'calc.exe', args: [] } },
    { id: 'b:notepad', name: 'Notepad', alt: 'المفكرة', kind: 'system', launch: { cmd: 'notepad.exe', args: [] } },
    { id: 'b:paint', name: 'Paint', alt: 'الرسام', kind: 'system', launch: { cmd: 'mspaint.exe', args: [] } },
    { id: 'b:settings', name: 'Settings', alt: 'الإعدادات', kind: 'system', launch: { cmd: 'explorer.exe', args: ['ms-settings:'] } },
    { id: 'b:explorer', name: 'File Explorer', alt: 'مستكشف الملفات', kind: 'system', launch: { cmd: 'explorer.exe', args: [] } },
    { id: 'b:taskmgr', name: 'Task Manager', alt: 'إدارة المهام', kind: 'system', launch: { cmd: 'taskmgr.exe', args: [] } }
  ];
  return [...out, ...shortcuts, ...builtins];
}

function parseDesktopEntry(txt) {
  const out = {};
  let inMain = false;
  for (const raw of txt.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('[')) { inMain = line === '[Desktop Entry]'; continue; }
    if (!inMain || !line || line.startsWith('#')) continue;
    const i = line.indexOf('=');
    if (i > 0) out[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return out;
}

async function linuxApps() {
  const dirs = ['/usr/share/applications', '/usr/local/share/applications', path.join(os.homedir(), '.local', 'share', 'applications')];
  const out = [];
  for (const d of dirs) {
    const files = await fsp.readdir(d).catch(() => []);
    for (const f of files) {
      if (!f.endsWith('.desktop')) continue;
      const e = parseDesktopEntry(await fsp.readFile(path.join(d, f), 'utf8').catch(() => ''));
      if (!e.Name || e.NoDisplay === 'true' || e.Hidden === 'true' || !e.Exec) continue;
      // نزيل رموز الحقول مثل %U و%f ونُشغّل البرنامج بدون وسائط
      const exec = e.Exec.replace(/%[a-zA-Z]/g, '').trim().split(/\s+/);
      out.push({ id: 'x:' + f, name: e.Name, kind: 'desktop', launch: { cmd: exec[0], args: exec.slice(1).map(a => a.replace(/^"|"$/g, '')) } });
    }
  }
  return out;
}

async function macApps() {
  const dirs = ['/Applications', path.join(os.homedir(), 'Applications')];
  const out = [];
  for (const d of dirs) {
    const files = await fsp.readdir(d).catch(() => []);
    for (const f of files) if (f.endsWith('.app')) out.push({ id: 'm:' + f, name: f.replace(/\.app$/, ''), kind: 'desktop', launch: { cmd: 'open', args: ['-a', path.join(d, f)] } });
  }
  return out;
}

async function scanApps() {
  const list = IS_WIN ? await windowsApps() : IS_MAC ? await macApps() : await linuxApps();
  const seen = new Set();
  return list.filter(a => { const k = norm(a.name); if (seen.has(k)) return false; seen.add(k); return true; });
}

export async function listApps() {
  if (Date.now() - cache.at < TTL && cache.list.length) return cache.list;
  if (!loading) loading = scanApps().then(list => { cache = { at: Date.now(), list }; return list; }).finally(() => { loading = null; });
  return loading;
}

function findApp(list, query) {
  const byId = list.find(a => a.id === query);
  if (byId) return byId;
  const q0 = norm(query).replace(/^(ال)?(تطبيق|برنامج|برامج)\s+/, '').replace(/^(app|application|program)\s+/, '').trim();
  const base = [q0, q0.replace(/^ال/, ''), 'ال' + q0].filter(x => x && x !== 'ال');
  const qs = [...new Set([...base, ...base.map(x => ALIASES[x]).filter(Boolean)])];
  const scored = [];
  for (const a of list) {
    const names = [norm(a.name), norm(a.alt)];
    let s = 0;
    for (const q of qs) for (const n of names) {
      if (!n || !q) continue;
      if (n === q) s = Math.max(s, 100);
      else if (n.startsWith(q)) s = Math.max(s, 80);
      else if (n.split(/[\s\-_.()]+/).includes(q)) s = Math.max(s, 70);
      else if (n.includes(q) && q.length > 2) s = Math.max(s, 50);
    }
    if (s) scored.push({ a, s: s - a.name.length / 100 });
  }
  scored.sort((x, y) => y.s - x.s);
  return scored[0]?.a || null;
}

export async function openApp(query) {
  const list = await listApps();
  const app = findApp(list, String(query || ''));
  if (!app) throw new Error(`لم أجد تطبيقاً باسم «${query}» على هذا الجهاز`);
  const r = await launchDetached(app.launch.cmd, app.launch.args);
  if (!r.ok) throw new Error('تعذّر تشغيل ' + app.name);
  return { id: app.id, name: app.name, kind: app.kind };
}

export async function openUrl(url) {
  const u = new URL(String(url || ''));
  if (!/^(https?|mailto):$/.test(u.protocol)) throw new Error('يُسمح فقط بروابط http و https و mailto');
  const href = u.toString();
  const [cmd, args] = IS_WIN ? ['rundll32.exe', ['url.dll,FileProtocolHandler', href]]
    : IS_MAC ? ['open', [href]] : ['xdg-open', [href]];
  const r = await launchDetached(cmd, args);
  if (!r.ok) throw new Error('تعذّر فتح الرابط');
  return href;
}

/** نسخ نص إلى الحافظة */
export async function copyToClipboard(text) {
  const t = String(text || '');
  if (IS_WIN) {
    const buf = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(t, 'utf16le')]);
    const r = await runProgram('clip.exe', [], { input: buf }).catch(() => null);
    if (!r || r.code !== 0) throw new Error('تعذّر النسخ إلى الحافظة');
    return true;
  }
  const cands = IS_MAC ? [['pbcopy', []]] : [['wl-copy', []], ['xclip', ['-selection', 'clipboard']], ['xsel', ['--clipboard', '--input']]];
  for (const [c, a] of cands) {
    const r = await runProgram(c, a, { timeout: 5000, input: t }).catch(() => null);
    if (r && r.code === 0) return true;
  }
  throw new Error('لا توجد أداة حافظة متاحة (ثبّت wl-clipboard أو xclip)');
}

export function systemInfo() {
  const gb = b => Math.round((b / 1024 ** 3) * 10) / 10;
  return {
    os: `${{ win32: 'Windows', linux: 'Linux', darwin: 'macOS' }[process.platform] || process.platform} ${os.release()}`,
    arch: process.arch, hostname: os.hostname(), cpu: os.cpus()[0]?.model?.trim(), cores: os.cpus().length,
    ram_total_gb: gb(os.totalmem()), ram_free_gb: gb(os.freemem()),
    uptime_hours: Math.round(os.uptime() / 360) / 10, user: os.userInfo().username
  };
}

/* ───────── الملفات: قراءة فقط داخل المجلدات المسموح بها ───────── */

async function resolveAllowed(p, roots) {
  if (!roots.length) throw new Error('لم يُحدَّد أي مجلد مسموح به في إعدادات الربط');
  const target = p ? (path.isAbsolute(p) ? p : path.join(roots[0], p)) : roots[0];
  const real = await fsp.realpath(target).catch(() => { throw new Error('المسار غير موجود: ' + p); });
  const cmp = s => (IS_WIN ? s.toLowerCase() : s);
  for (const r of roots) {
    const rr = await fsp.realpath(r).catch(() => null);
    if (rr && (cmp(real) === cmp(rr) || cmp(real).startsWith(cmp(rr) + path.sep))) return real;
  }
  throw new Error('هذا المسار خارج المجلدات المسموح بها');
}

export async function listFiles(p, roots) {
  if (!p && roots.length > 1) return { folders: roots };
  const dir = await resolveAllowed(p, roots);
  const ents = await fsp.readdir(dir, { withFileTypes: true });
  const items = [];
  for (const e of ents.slice(0, 300)) {
    if (e.name.startsWith('.')) continue;
    const st = await fsp.stat(path.join(dir, e.name)).catch(() => null);
    items.push({ name: e.name, type: e.isDirectory() ? 'folder' : 'file', size: st && !e.isDirectory() ? st.size : undefined, modified: st ? st.mtime.toISOString().slice(0, 16) : undefined });
  }
  return { path: dir, count: items.length, items };
}

export async function readFile(p, roots) {
  const file = await resolveAllowed(p, roots);
  const st = await fsp.stat(file);
  if (st.isDirectory()) return listFiles(file, roots);
  if (st.size > 400 * 1024) throw new Error('الملف كبير جداً للقراءة (الحد 400KB)');
  const buf = await fsp.readFile(file);
  if (buf.subarray(0, 8000).includes(0)) throw new Error('هذا ملف ثنائي (ليس نصياً) ولا يمكن قراءته');
  let text = buf.toString('utf8');
  const truncated = text.length > 60000;
  if (truncated) text = text.slice(0, 60000);
  return { path: file, size: st.size, truncated, content: text };
}
