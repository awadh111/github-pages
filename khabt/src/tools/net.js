/*
 * أدوات الشبكة للنموذج: قراءة الصفحات، البحث، الطقس، العملات.
 * كل طلب خارجي يمر بحماية SSRF: لا يُسمح بالوصول إلى عناوين الشبكة الداخلية.
 */
import dns from 'node:dns/promises';
import net from 'node:net';

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

function timeoutSignal(ms, parent) {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(new Error('انتهت مهلة الاتصال')), ms);
  if (parent) parent.addEventListener('abort', () => ac.abort(parent.reason), { once: true });
  ac.signal.addEventListener('abort', () => clearTimeout(t), { once: true });
  return ac.signal;
}

export function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const l = ip.toLowerCase();
  if (l.startsWith('::ffff:')) return isPrivateIp(l.slice(7));
  return l === '::1' || l === '::' || l.startsWith('fc') || l.startsWith('fd') || l.startsWith('fe80');
}

/** يمنع الوصول للشبكة الداخلية (حماية SSRF) */
export async function assertPublicUrl(u) {
  const x = new URL(u);
  if (!/^https?:$/.test(x.protocol)) throw new Error('يُسمح فقط بروابط http/https');
  const host = x.hostname.replace(/^\[|\]$/g, '');
  let addrs;
  if (net.isIP(host)) addrs = [host];
  else {
    try {
      addrs = (await Promise.race([
        dns.lookup(host, { all: true }),
        new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error('timeout'), { code: 'EAI_AGAIN' })), 4000))
      ])).map(a => a.address);
    } catch (e) {
      throw new Error(e.code === 'ENOTFOUND' || e.code === 'EAI_AGAIN' ? 'لا يوجد اتصال بالإنترنت' : e.message);
    }
  }
  if (!addrs.length || addrs.some(isPrivateIp)) throw new Error('غير مسموح بالوصول إلى عناوين الشبكة الداخلية');
}

export async function safeFetch(url, opts = {}, signal) {
  let cur = url;
  for (let i = 0; i < 5; i++) {
    await assertPublicUrl(cur);
    const r = await fetch(cur, {
      ...opts, redirect: 'manual', signal: timeoutSignal(20000, signal),
      headers: { 'User-Agent': UA, 'Accept-Language': 'ar,en;q=0.8', ...(opts.headers || {}) }
    });
    if (r.status >= 300 && r.status < 400 && r.headers.get('location')) {
      cur = new URL(r.headers.get('location'), cur).toString();
      if (opts.method === 'POST') opts = { ...opts, method: 'GET', body: undefined };
      continue;
    }
    return r;
  }
  throw new Error('تحويلات كثيرة جداً');
}

const ENT = { nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'", hellip: '…', mdash: '—', ndash: '–', laquo: '«', raquo: '»', rsquo: '’', lsquo: '‘', rdquo: '”', ldquo: '“' };

function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|\w+);/gi, (m, e) => {
    if (e[0] === '#') {
      const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) && n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m;
    }
    return ENT[e.toLowerCase()] ?? m;
  });
}

const stripTags = s => decodeEntities(String(s || '').replace(/<[^>]+>/g, '')).replace(/\s+/g, ' ').trim();

export function htmlToText(html) {
  let s = html.replace(/<(script|style|noscript|svg|template|iframe|head)\b[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<!--[\s\S]*?-->/g, ' ');
  s = s.replace(/<(nav|footer|aside)\b[\s\S]*?<\/\1>/gi, ' ');
  s = s.replace(/<(br|hr)\b[^>]*>/gi, '\n').replace(/<\/(p|div|li|h[1-6]|tr|section|article|header|blockquote|pre|table|ul|ol)>/gi, '\n');
  s = s.replace(/<li\b[^>]*>/gi, '\n• ').replace(/<h([1-6])\b[^>]*>/gi, '\n## ').replace(/<[^>]+>/g, ' ');
  s = decodeEntities(s).replace(/[ \t\f\v\r]+/g, ' ').replace(/ *\n */g, '\n').replace(/\n{3,}/g, '\n\n');
  return s.trim();
}

export async function fetchPage(url, signal) {
  const r = await safeFetch(url, { headers: { Accept: 'text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.5' } }, signal);
  if (!r.ok) throw new Error('تعذّر فتح الصفحة: خطأ ' + r.status);
  const type = r.headers.get('content-type') || '';
  if (!/text|json|xml/.test(type)) throw new Error('نوع المحتوى غير مدعوم: ' + type);
  const raw = (await r.text()).slice(0, 2_000_000);
  const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(raw);
  const text = /html/.test(type) ? htmlToText(raw) : raw;
  return { url: r.url || url, title: title ? stripTags(title[1]) : '', truncated: text.length > 14000, text: text.slice(0, 14000) };
}

export async function webSearch(query, signal) {
  const r = await safeFetch('https://html.duckduckgo.com/html/', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'q=' + encodeURIComponent(query) + '&kl=wt-wt'
  }, signal);
  if (!r.ok) throw new Error('محرك البحث غير متاح حالياً (' + r.status + ')');
  const html = await r.text();
  const results = [];
  for (const block of html.split(/class="result__body"|class="result results_links/).slice(1)) {
    const a = /class="result__a"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/.exec(block) || /href="([^"]+)"[^>]*class="result__a"[^>]*>([\s\S]*?)<\/a>/.exec(block);
    if (!a) continue;
    let href = decodeEntities(a[1]);
    const ud = /[?&]uddg=([^&]+)/.exec(href);
    if (ud) href = decodeURIComponent(ud[1]);
    if (href.startsWith('//')) href = 'https:' + href;
    if (/duckduckgo\.com\/y\.js|ad_domain|ad_provider/.test(href)) continue;
    const sn = /class="result__snippet"[^>]*>([\s\S]*?)<\/(a|div|td)>/.exec(block);
    results.push({ title: stripTags(a[2]), url: href, snippet: sn ? stripTags(sn[1]) : '' });
    if (results.length >= 8) break;
  }
  if (!results.length) throw new Error('لم أحصل على نتائج — قد يكون محرك البحث حظر الطلب مؤقتاً، حاول بعد قليل');
  return { query, results };
}

const WMO = { 0: 'صافٍ', 1: 'صافٍ غالباً', 2: 'غائم جزئياً', 3: 'غائم', 45: 'ضباب', 48: 'ضباب متجمد', 51: 'رذاذ خفيف', 53: 'رذاذ', 55: 'رذاذ كثيف', 61: 'مطر خفيف', 63: 'مطر', 65: 'مطر غزير', 71: 'ثلج خفيف', 73: 'ثلج', 75: 'ثلج كثيف', 80: 'زخات مطر', 81: 'زخات مطر متوسطة', 82: 'زخات مطر غزيرة', 95: 'عاصفة رعدية', 96: 'عاصفة رعدية مع برد', 99: 'عاصفة رعدية قوية مع برد' };

export async function weather(city, signal) {
  const g = await (await safeFetch(`https://geocoding-api.open-meteo.com/v1/search?count=1&language=ar&name=${encodeURIComponent(city)}`, {}, signal)).json();
  const loc = g.results?.[0];
  if (!loc) throw new Error('لم أجد مدينة بهذا الاسم: ' + city);
  const url = `https://api.open-meteo.com/v1/forecast?latitude=${loc.latitude}&longitude=${loc.longitude}&current=temperature_2m,apparent_temperature,relative_humidity_2m,wind_speed_10m,weather_code&daily=temperature_2m_max,temperature_2m_min,weather_code,precipitation_probability_max&timezone=auto&forecast_days=4`;
  const w = await (await safeFetch(url, {}, signal)).json();
  return {
    location: [loc.name, loc.admin1, loc.country].filter(Boolean).join('، '),
    now: { temp_c: w.current?.temperature_2m, feels_like_c: w.current?.apparent_temperature, humidity: w.current?.relative_humidity_2m, wind_kmh: w.current?.wind_speed_10m, condition: WMO[w.current?.weather_code] || '' },
    forecast: (w.daily?.time || []).map((d, k) => ({
      date: d, max_c: w.daily.temperature_2m_max[k], min_c: w.daily.temperature_2m_min[k],
      rain_chance: w.daily.precipitation_probability_max?.[k], condition: WMO[w.daily.weather_code[k]] || ''
    }))
  };
}

export async function currency(amount, from, to, signal) {
  from = String(from || '').toUpperCase().trim();
  to = String(to || '').toUpperCase().trim();
  const ALIAS = { 'ريال': 'SAR', 'ريال سعودي': 'SAR', 'دولار': 'USD', 'يورو': 'EUR', 'درهم': 'AED', 'جنيه': 'EGP', 'دينار كويتي': 'KWD', 'ين': 'JPY', 'استرليني': 'GBP', 'جنيه استرليني': 'GBP' };
  from = ALIAS[from] || from; to = ALIAS[to] || to;
  if (!/^[A-Z]{3}$/.test(from) || !/^[A-Z]{3}$/.test(to)) throw new Error('استخدم رموز العملات الدولية مثل SAR و USD');
  const j = await (await safeFetch(`https://open.er-api.com/v6/latest/${from}`, {}, signal)).json();
  if (j.result !== 'success' || !j.rates?.[to]) throw new Error('تعذّر الحصول على سعر الصرف');
  const rate = j.rates[to];
  const amt = Number(amount) || 1;
  return { amount: amt, from, to, rate, result: Math.round(amt * rate * 10000) / 10000, updated: j.time_last_update_utc };
}
