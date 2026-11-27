'use strict';
// درع — خادم المنصة: واجهة برمجية + ملفات الواجهة الأمامية

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Store } = require('./src/store');
const { parseTarget, resolveHost, TargetError, allowPrivate } = require('./src/targets');
const { runScan, scoreOf, SCAN_TYPES, CHECKS, ORDER } = require('./src/scanner');
const vulndb = require('./src/vulndb');
const { ipIntel } = require('./src/intel');
const { nmapAvailable } = require('./src/components');
const { fetchFollow } = require('./src/netutil');
const { isPrivateIp } = require('./src/targets');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
const TOKEN = process.env.DIR3_TOKEN || '';
const MAX_CONCURRENT = Number(process.env.MAX_CONCURRENT_SCANS || 2);
const PUBLIC = path.join(__dirname, 'public');
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const store = new Store(DATA_DIR);
vulndb.init(DATA_DIR);
let nmapInfo = null;
nmapAvailable().then((n) => (nmapInfo = n));

/* ------------------------------- أدوات ------------------------------- */

function send(res, status, body, headers = {}) {
  const isJson = typeof body !== 'string' && !Buffer.isBuffer(body);
  res.writeHead(status, {
    'Content-Type': isJson ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8',
    'Cache-Control': 'no-store',
    ...headers
  });
  res.end(isJson ? JSON.stringify(body) : body);
}

const fail = (res, status, message) => send(res, status, { error: message });

function readJson(req, limit = 32 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new HttpError(413, 'الطلب كبير جداً'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new HttpError(400, 'JSON غير صالح'));
      }
    });
    req.on('error', reject);
  });
}

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

const sessions = new Set();
function isAuthed(req) {
  if (!TOKEN) return true;
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ') && safeEqual(auth.slice(7), TOKEN)) return true;
  const sid = parseCookies(req).dir3_sid;
  return !!sid && sessions.has(sid);
}

// تحديد معدل إنشاء الفحوصات لكل عنوان
const rate = new Map();
function rateLimit(ip, max = 30, windowMs = 3600e3) {
  const now = Date.now();
  const arr = (rate.get(ip) || []).filter((t) => now - t < windowMs);
  if (arr.length >= max) return false;
  arr.push(now);
  rate.set(ip, arr);
  return true;
}

function newId() {
  return 'SCN-' + crypto.randomBytes(3).toString('hex').toUpperCase();
}

const SEVS = ['c', 'h', 'm', 'l', 'i'];
function counts(findings) {
  const c = { c: 0, h: 0, m: 0, l: 0, i: 0 };
  for (const f of findings || []) if (f.status === 'open') c[f.sev]++;
  return c;
}

function summary(s) {
  const { findings, intel, components, services, ...rest } = s;
  return { ...rest, counts: counts(findings) };
}

/** آخر فحص مكتمل لكل مضيف */
function latestByHost() {
  const map = new Map();
  for (const s of store.scans) {
    if (s.status !== 'done') continue;
    const prev = map.get(s.host);
    if (!prev || prev.finishedAt < s.finishedAt) map.set(s.host, s);
  }
  return [...map.values()];
}

/* ------------------------------- الطابور ------------------------------- */

const queue = [];
let running = 0;

function enqueue(scan) {
  queue.push(scan.id);
  pump();
}

function pump() {
  while (running < MAX_CONCURRENT && queue.length) {
    const id = queue.shift();
    const scan = store.scans.find((s) => s.id === id);
    if (!scan || scan.status !== 'queued') continue;
    running++;
    execute(scan).finally(() => {
      running--;
      pump();
    });
  }
}

async function execute(scan) {
  scan.status = 'running';
  scan.startedAt = new Date().toISOString();
  scan.progress = 0;
  store.save();
  try {
    const resolved = await resolveHost(scan.host);
    scan.ip = resolved.address;
    const result = await runScan(scan, resolved, (p, step) => {
      scan.progress = p;
      scan.step = step;
    });
    scan.findings = result.findings;
    scan.intel = result.intel;
    scan.components = result.components;
    scan.services = result.services;
    scan.requests = result.requests;
    scan.score = scoreOf(scan.findings);
    scan.status = 'done';
    scan.progress = 100;
    scan.step = null;
    scan.finishedAt = new Date().toISOString();
    for (const f of scan.findings) f.firstSeen = scan.finishedAt;
    markResolved(scan);
  } catch (e) {
    scan.status = 'failed';
    scan.error = e instanceof TargetError ? e.message : 'فشل الفحص: ' + e.message;
  }
  scan.finishedAt = scan.finishedAt || new Date().toISOString();
  scan.durationMs = Date.parse(scan.finishedAt) - Date.parse(scan.startedAt);
  store.save();
}

/** الثغرات التي اختفت مقارنة بالفحص السابق لنفس الهدف تُعلَّم «تمت معالجتها» */
function markResolved(scan) {
  const prev = store.scans
    .filter((s) => s.host === scan.host && s.id !== scan.id && s.status === 'done')
    .sort((a, b) => (a.finishedAt < b.finishedAt ? 1 : -1))[0];
  if (!prev) return;
  const keys = new Set(scan.findings.map((f) => f.key));
  const firstSeen = new Map(prev.findings.map((f) => [f.key, f.firstSeen || prev.finishedAt]));
  for (const f of scan.findings) if (firstSeen.has(f.key)) f.firstSeen = firstSeen.get(f.key);
  const ranChecks = new Set(scan.checks);
  for (const f of prev.findings) {
    if (f.status === 'open' && f.sev !== 'i' && ranChecks.has(f.check) && !keys.has(f.key)) {
      f.status = 'fixed';
      f.resolvedAt = scan.finishedAt;
    }
  }
  // انقل حالة «إيجابية كاذبة» إلى الفحص الجديد
  const fp = new Set(prev.findings.filter((f) => f.status === 'false_positive').map((f) => f.key));
  for (const f of scan.findings) if (fp.has(f.key)) f.status = 'false_positive';
  scan.score = scoreOf(scan.findings);
  const prevSame = store.scans
    .filter((s) => s.host === scan.host && s.id !== scan.id && s.status === 'done' && s.type === scan.type)
    .sort((a, b) => (a.finishedAt < b.finishedAt ? 1 : -1))[0];
  scan.previousScore = prevSame ? prevSame.score : null;
}

function createScan(input, origin = 'manual') {
  const t = parseTarget(input.target);
  const type = SCAN_TYPES[input.type] ? input.type : 'web';
  let checks = Array.isArray(input.checks) ? input.checks.filter((c) => CHECKS[c]) : SCAN_TYPES[type].checks;
  if (!checks.length) throw new HttpError(400, 'اختر فحصاً واحداً على الأقل');
  const scan = {
    id: newId(),
    target: String(input.target).trim().slice(0, 300),
    host: t.host,
    scheme: t.scheme,
    port: t.port,
    type,
    typeName: SCAN_TYPES[type].name,
    checks,
    intensity: input.intensity === 'gentle' ? 'gentle' : 'balanced',
    status: 'queued',
    progress: 0,
    origin,
    createdAt: new Date().toISOString(),
    findings: []
  };
  store.scans.push(scan);
  store.save();
  enqueue(scan);
  return scan;
}

/* ------------------------------- الجدولة ------------------------------- */

const EVERY = { daily: 86400e3, weekly: 7 * 86400e3, monthly: 30 * 86400e3 };

setInterval(() => {
  const now = Date.now();
  for (const sch of store.schedules) {
    if (Date.parse(sch.nextRunAt) <= now) {
      try {
        createScan(sch, 'schedule:' + sch.id);
      } catch (e) {
        console.error('[schedule]', e.message);
      }
      sch.lastRunAt = new Date().toISOString();
      sch.nextRunAt = new Date(now + EVERY[sch.every]).toISOString();
      store.save();
    }
  }
}, 60e3).unref();

/* ------------------------------- الإحصاءات ------------------------------- */

function stats(rangeDays) {
  const latest = latestByHost();
  const sev = { c: 0, h: 0, m: 0, l: 0 };
  const alerts = [];
  for (const s of latest) {
    for (const f of s.findings) {
      if (f.status !== 'open' || f.sev === 'i') continue;
      sev[f.sev]++;
      if (f.sev === 'c' || f.sev === 'h') alerts.push({ scanId: s.id, host: s.host, at: s.finishedAt, ...pick(f, ['id', 'sev', 'title', 'location', 'cvss']) });
    }
  }
  alerts.sort((a, b) => (a.sev === b.sev ? (a.at < b.at ? 1 : -1) : a.sev === 'c' ? -1 : 1));

  const day = 86400e3;
  const bucketMs = rangeDays > 30 ? 7 * day : day;
  const n = Math.ceil((rangeDays * day) / bucketMs);
  const start = Date.now() - n * bucketMs;
  const series = Array.from({ length: n }, (_, i) => ({ start: new Date(start + i * bucketMs).toISOString(), found: 0, fixed: 0 }));
  const idx = (iso) => Math.floor((Date.parse(iso) - start) / bucketMs);
  const seenKeys = new Set();
  for (const s of store.scans.filter((x) => x.status === 'done').sort((a, b) => (a.finishedAt > b.finishedAt ? 1 : -1))) {
    for (const f of s.findings) {
      if (f.sev === 'i') continue;
      const k = s.host + '|' + f.key;
      if (!seenKeys.has(k)) {
        seenKeys.add(k);
        const i = idx(s.finishedAt);
        if (i >= 0 && i < n) series[i].found++;
      }
      if (f.resolvedAt) {
        const i = idx(f.resolvedAt);
        if (i >= 0 && i < n) series[i].fixed++;
      }
    }
  }

  const score = latest.length ? Math.round(latest.reduce((a, s) => a + s.score, 0) / latest.length) : null;
  const prevScores = latest.filter((s) => s.previousScore != null);
  const scoreDelta = prevScores.length ? Math.round(prevScores.reduce((a, s) => a + (s.score - s.previousScore), 0) / prevScores.length) : null;
  const weekAgo = Date.now() - 7 * day;
  const newCritical = latest.reduce((a, s) => a + (Date.parse(s.finishedAt) > weekAgo ? s.findings.filter((f) => f.sev === 'c' && f.status === 'open').length : 0), 0);
  const resolved = [];
  for (const s of store.scans) for (const f of s.findings || []) if (f.resolvedAt && f.firstSeen) resolved.push(Date.parse(f.resolvedAt) - Date.parse(f.firstSeen));

  return {
    score,
    scoreDelta,
    openCritical: sev.c,
    newCritical,
    assets: new Set(store.scans.map((s) => s.host)).size,
    assetsScanned: latest.length,
    running: store.scans.filter((s) => s.status === 'running' || s.status === 'queued').length,
    schedules: store.schedules.length,
    totalScans: store.scans.length,
    severity: sev,
    series,
    bucket: bucketMs === day ? 'day' : 'week',
    alerts: alerts.slice(0, 6),
    recent: store.scans.slice(-6).reverse().map(summary)
  };
}

function pick(o, keys) {
  const r = {};
  for (const k of keys) r[k] = o[k];
  return r;
}

/* ------------------------------- الموجّه ------------------------------- */

async function api(req, res, url) {
  const p = url.pathname;
  const m = req.method;
  const clientIp = req.socket.remoteAddress;

  if (p === '/api/health') return send(res, 200, { ok: true });
  if (p === '/api/meta' && m === 'GET') {
    return send(res, 200, {
      types: Object.fromEntries(Object.entries(SCAN_TYPES).map(([k, v]) => [k, { name: v.name, checks: v.checks }])),
      checks: CHECKS,
      allowPrivate: allowPrivate(),
      order: ORDER,
      nmap: nmapInfo,
      nvdKey: !!process.env.NVD_API_KEY,
      authRequired: !!TOKEN,
      authed: isAuthed(req)
    });
  }
  if (p === '/api/login' && m === 'POST') {
    if (!TOKEN) return send(res, 200, { ok: true });
    if (!rateLimit('login:' + clientIp, 10, 15 * 60e3)) return fail(res, 429, 'محاولات كثيرة، حاول لاحقاً');
    const body = await readJson(req);
    if (!safeEqual(body.token || '', TOKEN)) return fail(res, 401, 'رمز الدخول غير صحيح');
    const sid = crypto.randomBytes(24).toString('hex');
    sessions.add(sid);
    const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
    return send(res, 200, { ok: true }, { 'Set-Cookie': `dir3_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secure}` });
  }
  if (p === '/api/logout' && m === 'POST') {
    sessions.delete(parseCookies(req).dir3_sid);
    return send(res, 200, { ok: true }, { 'Set-Cookie': 'dir3_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
  }

  if (!isAuthed(req)) return fail(res, 401, 'يجب تسجيل الدخول');

  // حماية CSRF بسيطة: الطلبات المعدِّلة يجب أن تكون JSON من نفس الأصل
  if (m !== 'GET' && !/application\/json/.test(req.headers['content-type'] || '') && m !== 'DELETE') {
    return fail(res, 415, 'يجب إرسال JSON');
  }

  if (p === '/api/stats' && m === 'GET') {
    const r = Number(url.searchParams.get('range')) || 30;
    return send(res, 200, stats([7, 30, 90].includes(r) ? r : 30));
  }

  if (p === '/api/ip' && m === 'GET') {
    if (!rateLimit('ip:' + clientIp, 120)) return fail(res, 429, 'تجاوزت الحد المسموح من الاستعلامات في الساعة');
    let t;
    try {
      t = parseTarget(url.searchParams.get('target') || '');
    } catch (e) {
      return fail(res, 400, e.message);
    }
    let primary = null;
    let headers = {};
    try {
      const r = await resolveHost(t.host);
      primary = r.address;
      // طلب واحد خفيف لكشف CDN/WAF من الرؤوس
      const scheme = t.scheme || 'https';
      const resp = await fetchFollow(`${scheme}://${t.host}${t.port ? ':' + t.port : ''}/`, { ip: r.address, family: r.family, timeout: 6000, maxBody: 2048 }).catch(() => null);
      if (resp) headers = resp.headers;
    } catch (e) {
      if (!(e instanceof TargetError)) throw e;
      if (!/داخلي/.test(e.message)) return fail(res, 400, e.message);
    }
    const intel = await ipIntel(t.host, { primaryIp: primary, headers });
    if (!intel.ips.length) return fail(res, 404, 'لا توجد عناوين IP لهذا النطاق');
    return send(res, 200, intel);
  }

  if (p === '/api/scans' && m === 'GET') {
    return send(res, 200, store.scans.slice().reverse().map(summary));
  }

  if (p === '/api/scans' && m === 'POST') {
    const body = await readJson(req);
    if (body.authorized !== true) return fail(res, 400, 'يجب الإقرار بأنك مخوّل بفحص هذا الهدف');
    if (!rateLimit('scan:' + clientIp)) return fail(res, 429, 'تجاوزت الحد المسموح من الفحوصات في الساعة');
    let t;
    try {
      t = parseTarget(body.target);
      await resolveHost(t.host);
    } catch (e) {
      if (e instanceof TargetError) return fail(res, 400, e.message);
      throw e;
    }
    const scan = createScan(body);
    if (EVERY[body.schedule]) {
      store.schedules.push({
        id: 'SCH-' + crypto.randomBytes(3).toString('hex').toUpperCase(),
        target: scan.target,
        host: scan.host,
        type: scan.type,
        checks: scan.checks,
        intensity: scan.intensity,
        every: body.schedule,
        createdAt: scan.createdAt,
        nextRunAt: new Date(Date.now() + EVERY[body.schedule]).toISOString()
      });
      store.save();
    }
    return send(res, 201, summary(scan));
  }

  let mm;
  if ((mm = p.match(/^\/api\/scans\/(SCN-[0-9A-F]{6})$/))) {
    const scan = store.scans.find((s) => s.id === mm[1]);
    if (!scan) return fail(res, 404, 'الفحص غير موجود');
    if (m === 'GET') {
      const prev = store.scans
        .filter((s) => s.host === scan.host && s.type === scan.type && s.id !== scan.id && s.status === 'done' && s.finishedAt < (scan.finishedAt || '9'))
        .sort((a, b) => (a.finishedAt < b.finishedAt ? 1 : -1))[0];
      return send(res, 200, { ...scan, counts: counts(scan.findings), previousScore: scan.previousScore ?? (prev ? prev.score : null) });
    }
    if (m === 'DELETE') {
      if (scan.status === 'running') return fail(res, 409, 'لا يمكن حذف فحص قيد التشغيل');
      store.data.scans = store.scans.filter((s) => s !== scan);
      store.save();
      return send(res, 200, { ok: true });
    }
  }

  if ((mm = p.match(/^\/api\/scans\/(SCN-[0-9A-F]{6})\/rescan$/)) && m === 'POST') {
    const scan = store.scans.find((s) => s.id === mm[1]);
    if (!scan) return fail(res, 404, 'الفحص غير موجود');
    if (!rateLimit('scan:' + clientIp)) return fail(res, 429, 'تجاوزت الحد المسموح من الفحوصات في الساعة');
    const n = createScan({ target: scan.target, type: scan.type, checks: scan.checks, intensity: scan.intensity }, 'rescan:' + scan.id);
    return send(res, 201, summary(n));
  }

  if ((mm = p.match(/^\/api\/scans\/(SCN-[0-9A-F]{6})\/findings\/(F-[0-9a-f]{8})$/)) && m === 'PATCH') {
    const scan = store.scans.find((s) => s.id === mm[1]);
    const f = scan && scan.findings.find((x) => x.id === mm[2]);
    if (!f) return fail(res, 404, 'النتيجة غير موجودة');
    const body = await readJson(req);
    if (!['open', 'false_positive', 'accepted', 'fixed'].includes(body.status)) return fail(res, 400, 'حالة غير صالحة');
    f.status = body.status;
    if (body.status === 'fixed') f.resolvedAt = new Date().toISOString();
    else delete f.resolvedAt;
    if (typeof body.note === 'string') f.note = body.note.slice(0, 500);
    scan.score = scoreOf(scan.findings.filter((x) => x.status === 'open' || x.status === 'accepted'));
    store.save();
    return send(res, 200, f);
  }

  if (p === '/api/assets' && m === 'GET') {
    const latest = new Map(latestByHost().map((s) => [s.host, s]));
    const hosts = new Map();
    for (const s of store.scans) {
      const a = hosts.get(s.host) || { host: s.host, target: s.target, scans: 0, lastScanAt: null };
      a.scans++;
      a.lastScanAt = s.createdAt > (a.lastScanAt || '') ? s.createdAt : a.lastScanAt;
      hosts.set(s.host, a);
    }
    const out = [...hosts.values()].map((a) => {
      const l = latest.get(a.host);
      const pip = l && l.intel ? l.intel.ips.find((x) => x.primary) || l.intel.ips[0] : null;
      return { ...a, ip: l && l.ip, asn: pip && pip.asn ? `AS${pip.asn.asn} ${pip.asn.name}` : null, country: pip ? (pip.asn && pip.asn.country) || (pip.rdap && pip.rdap.country) || null : null, cdn: l && l.intel && l.intel.cdn ? l.intel.cdn.name : null, score: l ? l.score : null, lastScanId: l && l.id, counts: l ? counts(l.findings) : null, schedule: store.schedules.find((x) => x.host === a.host) || null };
    });
    return send(res, 200, out.sort((a, b) => (a.lastScanAt < b.lastScanAt ? 1 : -1)));
  }

  if (p === '/api/findings' && m === 'GET') {
    const q = (url.searchParams.get('q') || '').toLowerCase();
    const sevF = url.searchParams.get('sev');
    const out = [];
    for (const s of latestByHost()) {
      for (const f of s.findings) {
        if (f.sev === 'i' || f.status !== 'open') continue;
        if (sevF && SEVS.includes(sevF) && f.sev !== sevF) continue;
        if (q && !(f.title + ' ' + f.location + ' ' + s.host + ' ' + f.cwe).toLowerCase().includes(q)) continue;
        out.push({ ...pick(f, ['id', 'sev', 'title', 'location', 'cwe', 'cvss', 'check']), host: s.host, scanId: s.id, at: s.finishedAt });
      }
    }
    const rank = { c: 0, h: 1, m: 2, l: 3 };
    return send(res, 200, out.sort((a, b) => rank[a.sev] - rank[b.sev] || b.cvss - a.cvss));
  }

  if (p === '/api/schedules' && m === 'GET') return send(res, 200, store.schedules);
  if ((mm = p.match(/^\/api\/schedules\/(SCH-[0-9A-F]{6})$/)) && m === 'DELETE') {
    store.data.schedules = store.schedules.filter((s) => s.id !== mm[1]);
    store.save();
    return send(res, 200, { ok: true });
  }

  return fail(res, 404, 'غير موجود');
}

/* ------------------------------- الملفات الثابتة ------------------------------- */

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json', '.ico': 'image/x-icon', '.png': 'image/png' };

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Cross-Origin-Opener-Policy': 'same-origin'
};

function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel === '/' || !path.extname(rel)) rel = '/index.html';
  const file = path.normalize(path.join(PUBLIC, rel));
  if (!file.startsWith(PUBLIC + path.sep)) return fail(res, 403, 'ممنوع');
  fs.readFile(file, (err, buf) => {
    if (err) return fail(res, 404, 'غير موجود');
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
    res.end(buf);
  });
}

const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname.startsWith('/api/')) await api(req, res, url);
    else if (req.method === 'GET' || req.method === 'HEAD') serveStatic(req, res, url);
    else fail(res, 405, 'طريقة غير مسموحة');
  } catch (e) {
    if (e instanceof HttpError) return fail(res, e.status, e.message);
    console.error(e);
    if (!res.headersSent) fail(res, 500, 'خطأ داخلي في الخادم');
  }
});

if (require.main === module) {
  server.listen(PORT, HOST, () => {
    console.log(`\n  درع يعمل على http://${HOST}:${PORT}`);
    if (!TOKEN && HOST !== '127.0.0.1' && HOST !== 'localhost') {
      console.warn('  ⚠  الخادم مكشوف على الشبكة بدون DIR3_TOKEN — أي شخص يمكنه تشغيل فحوصات.');
    }
    if (allowPrivate()) console.log('  ℹ  فحص العناوين الداخلية مسموح (ALLOW_PRIVATE=1)');
  });
  const shutdown = () => {
    store.flush();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

module.exports = { server, store };
