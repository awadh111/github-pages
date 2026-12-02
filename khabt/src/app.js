/*
 * خبت — الموجّه الرئيسي: يربط المسارات بالوحدات، ويطبّق قواعد الوصول:
 *   - من الجهاز نفسه: كل شيء.
 *   - من الجوال (LAN، بعد تفعيله وربطه برمز): المحادثة والمحادثات والقراءة فقط.
 *     الإعدادات والنماذج والجهاز والحماية تبقى على الجهاز نفسه.
 */
import http from 'node:http';
import { APP_ID, VERSION, PORT, getSettings } from './config.js';
import { sendJson, readJson, getCookie, isLoopback, pairToken, tokenMatches, serveStatic, securityHeaders } from './http/index.js';
import { handleChat } from './chat.js';
import { handleSecurity } from './routes/security.js';
import { listConversations, getConversation, saveConversation, deleteConversation, validId } from './conversations.js';
import { publicSettings, applySettings } from './settings.js';
import { listModels, ollamaStatus, pullModel, deleteModel } from './models.js';
import { publicServices } from './services.js';
import { activeTools } from './tools/index.js';
import * as device from './device/index.js';

const ALLOWED_HOSTS = new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]);
const failures = new Map(); // IP → { count, until }

const PAIR_PAGE = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ربط خبت</title><style>body{font-family:system-ui,sans-serif;background:#f5f1ea;color:#1d1a16;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:#fff;border-radius:18px;padding:28px;width:min(92vw,360px);box-shadow:0 8px 30px #0001}h1{font-size:20px;margin:0 0 8px}p{color:#6b6257;font-size:14px}
input{width:100%;box-sizing:border-box;font-size:22px;letter-spacing:6px;text-align:center;padding:12px;border:1px solid #d8cfc2;border-radius:12px;margin:12px 0}
button{width:100%;padding:12px;border:0;border-radius:12px;background:#b5651d;color:#fff;font-size:16px}</style></head>
<body><main><h1>ربط جهازك بخبت</h1><p>أدخل الرمز المكوّن من 6 أرقام الظاهر في إعدادات خبت على الكمبيوتر.</p>
<form method="post" action="/pair"><input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" required autofocus><button>ربط</button></form></main></body></html>`;

function sendHtml(res, status, html) {
  securityHeaders(res);
  res.writeHead(status, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(html);
}

async function readForm(req) {
  const raw = await new Promise((resolve, reject) => {
    let d = '';
    req.setEncoding('utf8');
    req.on('data', c => { d += c; if (d.length > 1000) reject(new Error('too big')); });
    req.on('end', () => resolve(d));
    req.on('error', reject);
  });
  return Object.fromEntries(new URLSearchParams(raw));
}

async function handlePair(req, res) {
  const ip = req.socket.remoteAddress || '';
  const f = failures.get(ip);
  if (f && f.until > Date.now()) return sendHtml(res, 429, PAIR_PAGE.replace('<form', '<p style="color:#b00">محاولات كثيرة — انتظر دقيقة</p><form'));
  if (req.method === 'GET') return sendHtml(res, 200, PAIR_PAGE);
  const body = await readForm(req);
  const s = getSettings();
  if (!s.lan.enabled || !tokenMatches(String(body.code || '').padStart(6, '0').slice(0, 6), s.lan.code)) {
    const n = (f?.count || 0) + 1;
    failures.set(ip, { count: n, until: n >= 5 ? Date.now() + 60_000 : 0 });
    return sendHtml(res, 401, PAIR_PAGE.replace('<form', '<p style="color:#b00">الرمز غير صحيح</p><form'));
  }
  failures.delete(ip);
  res.writeHead(303, {
    Location: '/',
    'Set-Cookie': `khabt_pair=${pairToken(s)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000`
  });
  res.end();
}

/** API للكتابة من المتصفح يجب أن يكون من الأصل نفسه (يمنع طلبات من مواقع أخرى) */
function sameOriginWrite(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try { return new URL(origin).host === req.headers.host; } catch { return false; }
}

async function route(req, res) {
  const local = isLoopback(req.socket.remoteAddress);
  const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
  const p = url.pathname;
  const M = req.method;

  if (local) {
    // حماية من DNS rebinding: لا نقبل إلا أسماء الجهاز المعروفة
    if (!ALLOWED_HOSTS.has(req.headers.host || '')) return sendJson(res, 403, { error: 'Host غير مسموح' });
  } else {
    if (!getSettings().lan.enabled) { res.writeHead(403); return res.end('LAN access disabled'); }
    if (p === '/pair') return handlePair(req, res);
    const tok = getCookie(req, 'khabt_pair');
    if (!tokenMatches(tok, pairToken(getSettings()))) {
      if (p.startsWith('/api/')) return sendJson(res, 401, { error: 'هذا الجهاز غير مربوط' });
      res.writeHead(303, { Location: '/pair' });
      return res.end();
    }
    // من الجوال: لا إدارة ولا أسرار
    const adminOnly = p.startsWith('/api/security') || p.startsWith('/api/settings') || p.startsWith('/api/models/') || p.startsWith('/api/device/') || p === '/api/models';
    if (adminOnly && !(p === '/api/models' && M === 'GET')) return sendJson(res, 403, { error: 'هذه الصفحة متاحة من الكمبيوتر نفسه فقط' });
  }
  if (M !== 'GET' && M !== 'HEAD' && !sameOriginWrite(req)) return sendJson(res, 403, { error: 'طلب من أصل غير مسموح' });

  if (p === '/api/health') return sendJson(res, 200, { app: APP_ID, version: VERSION, ollama: await ollamaStatus() });
  if (p === '/api/settings' && M === 'GET') return sendJson(res, 200, publicSettings(local));
  if (p === '/api/settings' && M === 'POST') {
    const r = await applySettings(await readJson(req));
    return sendJson(res, 200, { settings: publicSettings(true), ...r });
  }
  if (p === '/api/services' && M === 'GET') return sendJson(res, 200, publicServices());
  if (p === '/api/tools' && M === 'GET') return sendJson(res, 200, { active: activeTools(getSettings()).map(t => ({ name: t.name, group: t.group, icon: t.icon })) });

  if (p === '/api/models' && M === 'GET') return sendJson(res, 200, await listModels());
  if (p === '/api/models/pull' && M === 'POST') {
    const b = await readJson(req);
    const name = String(b.name || '').trim();
    if (!/^[\w.:/-]{1,120}$/.test(name)) return sendJson(res, 400, { error: 'اسم النموذج غير صالح' });
    res.writeHead(200, { 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store' });
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableEnded) ac.abort(); });
    const emit = o => { if (!res.writableEnded) res.write(JSON.stringify(o) + '\n'); };
    try { await pullModel(name, emit, ac.signal); emit({ t: 'done' }); }
    catch (e) { emit({ t: 'error', error: e.message }); }
    return res.end();
  }
  if (p.startsWith('/api/models/') && M === 'DELETE') {
    const name = decodeURIComponent(p.slice('/api/models/'.length));
    if (!/^[\w.:/-]{1,120}$/.test(name)) return sendJson(res, 400, { error: 'اسم النموذج غير صالح' });
    await deleteModel(name);
    return sendJson(res, 200, { ok: true });
  }

  if (p === '/api/chat' && M === 'POST') return handleChat(req, res);

  if (p === '/api/conversations' && M === 'GET') return sendJson(res, 200, await listConversations());
  const cm = /^\/api\/conversations\/([^/]+)$/.exec(p);
  if (cm) {
    const id = cm[1];
    if (!validId(id)) return sendJson(res, 400, { error: 'معرّف غير صالح' });
    if (M === 'GET') {
      try { return sendJson(res, 200, await getConversation(id)); }
      catch { return sendJson(res, 404, { error: 'المحادثة غير موجودة' }); }
    }
    if (M === 'PUT') {
      const c = await saveConversation(id, await readJson(req));
      return sendJson(res, 200, { ok: true, updatedAt: c.updatedAt });
    }
    if (M === 'DELETE') { await deleteConversation(id); return sendJson(res, 200, { ok: true }); }
  }

  if (p === '/api/device/apps' && M === 'GET') {
    const list = await device.listApps();
    return sendJson(res, 200, { apps: list.map(a => ({ id: a.id, name: a.name, kind: a.kind })).slice(0, 2000) });
  }
  if (p === '/api/device/open' && M === 'POST') {
    const b = await readJson(req);
    return sendJson(res, 200, { ok: true, app: await device.openApp(String(b.id || b.name || '')) });
  }
  if (p === '/api/device/info' && M === 'GET') return sendJson(res, 200, device.systemInfo());

  if (p.startsWith('/api/security')) {
    if (!local) return sendJson(res, 403, { error: 'الحماية متاحة من الكمبيوتر نفسه فقط' });
    return handleSecurity(req, res, p, url);
  }

  if (p.startsWith('/api/')) return sendJson(res, 404, { error: 'مسار غير موجود' });
  return serveStatic(req, res, p);
}

export function createApp() {
  return http.createServer((req, res) => {
    securityHeaders(res);
    route(req, res).catch(e => {
      if (res.headersSent) { res.end(); return; }
      // أخطاء التطبيق (رسائل عربية مقصودة) → 400، أخطاء النظام (ENOENT...) → 404/500، والأخطاء البرمجية غير المتوقعة → 500
      const status = e.status || (e.code === 'ENOENT' ? 404 : (e.code || e.constructor !== Error ? 500 : 400));
      if (status === 500) console.error('  ! خطأ داخلي:', e);
      sendJson(res, status, { error: status === 500 ? 'حدث خطأ داخلي، راجع سجل التشغيل' : (e.message || 'خطأ') });
    });
  });
}
