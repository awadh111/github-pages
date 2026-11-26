'use strict';
// محرك الفحص: فحوصات غير تدميرية لتقييم الوضع الأمني لهدف مُصرّح بفحصه

const dns = require('node:dns').promises;
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { request, fetchFollow, tcpProbe, tlsProbe } = require('./netutil');

const CVSS = { c: 9.1, h: 7.5, m: 5.3, l: 3.1, i: 0 };

const SCAN_TYPES = {
  quick: { name: 'فحص سريع', checks: ['ports', 'tls', 'headers', 'components'], ports: 'quick' },
  web: { name: 'تطبيق ويب شامل', checks: ['tls', 'headers', 'web', 'components', 'dns'], ports: 'quick' },
  net: { name: 'البنية الشبكية', checks: ['ports', 'tls', 'components', 'dns'], ports: 'full' },
  api: { name: 'واجهات API', checks: ['tls', 'headers', 'web', 'components'], ports: 'quick' }
};

const CHECKS = {
  ports: 'فحص المنافذ والخدمات',
  tls: 'تكوين SSL/TLS',
  headers: 'رؤوس الأمان',
  web: 'ثغرات إعدادات الويب',
  components: 'كشف الإصدارات والمكونات',
  dns: 'أمان DNS والبريد'
};

const PORTS_QUICK = [21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017];
const PORTS_FULL = PORTS_QUICK.concat([53, 110, 111, 135, 139, 143, 465, 587, 993, 995, 1433, 1521, 2049, 2375, 2376, 5000, 5601, 5900, 5984, 8000, 8081, 8888, 9000, 9090, 9200, 11211]);

const PORT_INFO = {
  21: ['FTP', 'm', 'بروتوكول FTP ينقل البيانات وكلمات المرور دون تشفير.'],
  22: ['SSH', 'i', null],
  23: ['Telnet', 'h', 'Telnet ينقل كل شيء بنص واضح بما فيه بيانات الدخول، ويجب تعطيله.'],
  25: ['SMTP', 'i', null],
  53: ['DNS', 'i', null],
  80: ['HTTP', 'i', null],
  110: ['POP3', 'l', 'بروتوكول بريد قد ينقل بيانات الدخول دون تشفير.'],
  111: ['RPCbind', 'm', 'خدمة RPC مكشوفة قد تكشف خدمات داخلية.'],
  135: ['MS-RPC', 'h', 'خدمة Windows RPC لا يجب أن تكون مكشوفة للإنترنت.'],
  139: ['NetBIOS', 'h', 'خدمة NetBIOS مكشوفة تسهّل جمع المعلومات والهجمات على مشاركة الملفات.'],
  143: ['IMAP', 'l', 'بروتوكول بريد قد ينقل بيانات الدخول دون تشفير.'],
  443: ['HTTPS', 'i', null],
  445: ['SMB', 'h', 'مشاركة ملفات Windows مكشوفة للإنترنت — هدف شائع لبرمجيات الفدية.'],
  465: ['SMTPS', 'i', null],
  587: ['SMTP Submission', 'i', null],
  993: ['IMAPS', 'i', null],
  995: ['POP3S', 'i', null],
  1433: ['MS SQL Server', 'h', 'قاعدة بيانات مكشوفة مباشرة للإنترنت.'],
  1521: ['Oracle DB', 'h', 'قاعدة بيانات مكشوفة مباشرة للإنترنت.'],
  2049: ['NFS', 'h', 'مشاركة ملفات NFS مكشوفة للإنترنت.'],
  2375: ['Docker API (بدون TLS)', 'c', 'واجهة Docker دون تشفير تتيح السيطرة الكاملة على الخادم.'],
  2376: ['Docker API', 'm', 'واجهة إدارة Docker مكشوفة للإنترنت.'],
  3306: ['MySQL', 'h', 'قاعدة بيانات مكشوفة مباشرة للإنترنت.'],
  3389: ['RDP', 'h', 'سطح المكتب البعيد مكشوف للإنترنت — معرّض لهجمات التخمين والثغرات.'],
  5000: ['HTTP (تطوير)', 'l', 'منفذ يُستخدم غالباً لخوادم التطوير.'],
  5432: ['PostgreSQL', 'h', 'قاعدة بيانات مكشوفة مباشرة للإنترنت.'],
  5601: ['Kibana', 'h', 'لوحة Kibana مكشوفة قد تكشف السجلات والبيانات.'],
  5900: ['VNC', 'h', 'وصول VNC البعيد مكشوف للإنترنت.'],
  5984: ['CouchDB', 'c', 'قاعدة بيانات CouchDB مكشوفة، وكثيراً ما تكون بدون مصادقة.'],
  6379: ['Redis', 'c', 'Redis مكشوف للإنترنت، وغالباً بدون مصادقة، ويمكن استغلاله لتنفيذ أوامر.'],
  8000: ['HTTP بديل', 'l', 'خدمة ويب على منفذ غير قياسي.'],
  8080: ['HTTP بديل', 'l', 'خدمة ويب على منفذ غير قياسي — تحقّق أنها ليست لوحة إدارة.'],
  8081: ['HTTP بديل', 'l', 'خدمة ويب على منفذ غير قياسي.'],
  8443: ['HTTPS بديل', 'l', 'خدمة ويب على منفذ غير قياسي — تحقّق أنها ليست لوحة إدارة.'],
  8888: ['HTTP بديل', 'l', 'خدمة ويب على منفذ غير قياسي.'],
  9000: ['HTTP بديل', 'l', 'خدمة ويب على منفذ غير قياسي.'],
  9090: ['لوحة إدارة', 'm', 'منفذ تستخدمه لوحات إدارة مثل Prometheus/Cockpit.'],
  9200: ['Elasticsearch', 'c', 'Elasticsearch مكشوف للإنترنت — مصدر شائع لتسريب البيانات.'],
  11211: ['Memcached', 'c', 'Memcached مكشوف — يُستغل لتسريب البيانات وهجمات التضخيم.'],
  27017: ['MongoDB', 'c', 'MongoDB مكشوف للإنترنت، وكثيراً ما يكون بدون مصادقة.']
};

// إصدارات قديمة/منتهية الدعم معروفة (مقارنة تقريبية)
const OUTDATED = [
  { re: /nginx\/(\d+)\.(\d+)\.(\d+)/i, name: 'nginx', min: [1, 24, 0] },
  { re: /apache\/(\d+)\.(\d+)\.(\d+)/i, name: 'Apache httpd', min: [2, 4, 58] },
  { re: /php\/(\d+)\.(\d+)\.(\d+)/i, name: 'PHP', min: [8, 1, 0] },
  { re: /openssl\/(\d+)\.(\d+)\.(\d+)/i, name: 'OpenSSL', min: [3, 0, 0] },
  { re: /microsoft-iis\/(\d+)\.(\d+)()/i, name: 'IIS', min: [10, 0, 0] }
];

function cmpVer(a, b) {
  for (let i = 0; i < 3; i++) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d) return d;
  }
  return 0;
}

function trim(s, n = 600) {
  s = String(s == null ? '' : s);
  return s.length > n ? s.slice(0, n) + '…' : s;
}

class Context {
  constructor(scan, resolved) {
    this.scan = scan;
    this.host = scan.host;
    this.ip = resolved.address;
    this.family = resolved.family;
    this.isIp = !!net.isIP(scan.host);
    this.port = scan.port;
    this.counter = { n: 0 };
    this.findings = [];
    this.main = null;
    this.httpsOk = null;
    this.openPorts = null;
    this.gentle = scan.intensity === 'gentle';
  }
  hostPort(defaultPort) {
    const p = this.port || defaultPort;
    const h = net.isIPv6(this.host) ? `[${this.host}]` : this.host;
    return p === 443 || p === 80 ? h : `${h}:${p}`;
  }
  get baseUrl() {
    if (this.port) return `${this.scan.scheme}://${this.hostPort(this.port)}`;
    return this.httpsOk === false ? `http://${this.hostPort(80)}` : `https://${this.hostPort(443)}`;
  }
  req(url, opts = {}) {
    return request(url, { ip: this.ip, family: this.family, counter: this.counter, ...opts });
  }
  add(f) {
    const sev = f.sev;
    this.findings.push({
      id: 'F-' + crypto.randomBytes(4).toString('hex'),
      key: f.key,
      check: f.check,
      sev,
      title: f.title,
      location: f.location || this.host,
      cwe: f.cwe || '—',
      cvss: f.cvss != null ? f.cvss : CVSS[sev],
      desc: f.desc,
      evidence: trim(f.evidence || '', 1500),
      fix: f.fix || '',
      status: 'open'
    });
  }
}

/* ---------------------------------- الفحوصات ---------------------------------- */

async function checkPorts(ctx, set) {
  const list = set === 'full' ? PORTS_FULL : PORTS_QUICK;
  const open = [];
  const concurrency = ctx.gentle ? 4 : 12;
  let i = 0;
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (i < list.length) {
        const port = list[i++];
        ctx.counter.n++;
        if (await tcpProbe(ctx.ip, port, ctx.gentle ? 2500 : 1500)) open.push(port);
      }
    })
  );
  open.sort((a, b) => a - b);
  ctx.openPorts = open;
  ctx.add({
    key: 'ports:summary',
    check: 'ports',
    sev: 'i',
    title: `المنافذ المفتوحة (${open.length} من ${list.length} منفذاً تم فحصه)`,
    location: ctx.ip,
    desc: open.length ? 'قائمة المنافذ التي استجابت لاتصال TCP. راجع ضرورة كشف كل خدمة للإنترنت.' : 'لم يستجب أي منفذ من القائمة المفحوصة.',
    evidence: open.map((p) => `${p}/tcp  open  ${(PORT_INFO[p] || ['غير معروف'])[0]}`).join('\n') || 'no open ports',
    fix: 'أغلق كل منفذ لا تحتاجه، وقيّد الوصول إلى الخدمات الإدارية عبر جدار حماية أو VPN.'
  });
  for (const p of open) {
    const [svc, sev, desc] = PORT_INFO[p] || ['خدمة غير معروفة', 'l', 'منفذ مفتوح لخدمة غير معروفة.'];
    if (sev === 'i' || !desc) continue;
    ctx.add({
      key: 'ports:' + p,
      check: 'ports',
      sev,
      title: `خدمة ${svc} مكشوفة على المنفذ ${p}`,
      location: `${ctx.ip}:${p}/tcp`,
      cwe: 'CWE-284',
      desc,
      evidence: `TCP connect ${ctx.ip}:${p} → open`,
      fix: 'إن لم تكن الخدمة مطلوبة للعامة: أغلق المنفذ أو قيّده بقائمة عناوين مسموح بها، وضعها خلف VPN، وفعّل المصادقة القوية.'
    });
  }
}

async function checkTls(ctx) {
  const port = ctx.port && ctx.scan.scheme === 'https' ? ctx.port : 443;
  let info;
  try {
    ctx.counter.n++;
    info = await tlsProbe(ctx.ip, port, ctx.host);
    ctx.httpsOk = true;
  } catch (e) {
    ctx.httpsOk = false;
    let httpOpen = false;
    try {
      ctx.counter.n++;
      httpOpen = await tcpProbe(ctx.ip, ctx.port && ctx.scan.scheme === 'http' ? ctx.port : 80, 2000);
    } catch {}
    if (httpOpen) {
      ctx.add({
        key: 'tls:none',
        check: 'tls',
        sev: 'h',
        title: 'الموقع لا يدعم HTTPS',
        location: `${ctx.host}:${port}`,
        cwe: 'CWE-319',
        desc: 'تعذّرت مصافحة TLS بينما خدمة HTTP تعمل؛ أي أن الاتصال بالموقع يتم دون تشفير ويمكن اعتراضه.',
        evidence: `TLS handshake ${ctx.host}:${port} → ${e.code || e.message}`,
        fix: 'فعّل HTTPS بشهادة موثوقة (مثل Let’s Encrypt) ووجّه كل حركة HTTP إليه.'
      });
    }
    return;
  }

  const cert = info.cert || {};
  const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
  const days = validTo ? Math.floor((validTo - Date.now()) / 86400000) : null;
  const issuer = cert.issuer ? cert.issuer.O || cert.issuer.CN || '' : '';
  const subject = cert.subject ? cert.subject.CN || '' : '';
  const evidence =
    `Subject CN : ${subject}\nIssuer     : ${issuer}\nValid to   : ${cert.valid_to || '?'}\n` +
    `SAN        : ${trim(cert.subjectaltname || '-', 300)}\nProtocol   : ${info.protocol}\nCipher     : ${info.cipher && info.cipher.name}`;

  ctx.add({
    key: 'tls:summary',
    check: 'tls',
    sev: 'i',
    title: 'تفاصيل شهادة TLS',
    location: `${ctx.host}:${port}`,
    desc: `الشهادة صادرة من «${issuer || 'غير معروف'}»${days != null ? ` وتنتهي بعد ${days} يوماً` : ''}. البروتوكول المتفاوض عليه ${info.protocol}.`,
    evidence
  });

  if (days != null && days < 0) {
    ctx.add({ key: 'tls:expired', check: 'tls', sev: 'c', title: 'شهادة SSL منتهية الصلاحية', location: `${ctx.host}:${port}`, cwe: 'CWE-298',
      desc: `انتهت صلاحية الشهادة منذ ${-days} يوماً. ستعرض المتصفحات تحذيراً وقد يتعرض المستخدمون لهجمات الوسيط.`, evidence,
      fix: 'جدّد الشهادة فوراً وفعّل التجديد التلقائي (ACME).' });
  } else if (days != null && days < 30) {
    ctx.add({ key: 'tls:expiring', check: 'tls', sev: days < 14 ? 'h' : 'm', title: `شهادة SSL تنتهي خلال ${days} يوماً`, location: `${ctx.host}:${port}`, cwe: 'CWE-298',
      desc: 'اقترب موعد انتهاء الشهادة؛ انتهاؤها سيعطّل الوصول الآمن إلى الموقع.', evidence,
      fix: 'جدّد الشهادة الآن وفعّل التجديد التلقائي مع تنبيه قبل الانتهاء.' });
  }

  if (!info.authorized && !(days != null && days < 0)) {
    const err = info.authorizationError || '';
    let title = 'سلسلة الشهادة غير موثوقة';
    if (/SELF_SIGNED/.test(err)) title = 'شهادة موقّعة ذاتياً';
    if (/ALTNAME|HOSTNAME/.test(err)) title = 'الشهادة لا تطابق اسم النطاق';
    ctx.add({ key: 'tls:untrusted', check: 'tls', sev: 'h', title, location: `${ctx.host}:${port}`, cwe: 'CWE-295',
      desc: 'لا يمكن للمتصفحات التحقق من هوية الخادم، ما يجعل المستخدمين عرضة لهجمات انتحال الهوية والوسيط.',
      evidence: `authorizationError: ${err}\n` + evidence,
      fix: 'استخدم شهادة من جهة إصدار موثوقة تغطي اسم النطاق، وأرسل السلسلة الوسيطة كاملة.' });
  } else if (!ctx.isIp && cert.subject) {
    const mismatch = tls.checkServerIdentity(ctx.host, cert);
    if (mismatch) {
      ctx.add({ key: 'tls:mismatch', check: 'tls', sev: 'h', title: 'الشهادة لا تطابق اسم النطاق', location: `${ctx.host}:${port}`, cwe: 'CWE-297',
        desc: 'اسم النطاق غير موجود في الشهادة (CN/SAN).', evidence: String(mismatch.message) + '\n' + evidence,
        fix: 'أصدر شهادة تتضمن اسم النطاق في حقل SAN.' });
    }
  }

  // دعم البروتوكولات القديمة
  try {
    ctx.counter.n++;
    const legacy = await tlsProbe(ctx.ip, port, ctx.host, { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT@SECLEVEL=0' }, 5000);
    ctx.add({ key: 'tls:legacy', check: 'tls', sev: 'm', title: `الخادم يقبل بروتوكول قديم (${legacy.protocol})`, location: `${ctx.host}:${port}`, cwe: 'CWE-327',
      desc: 'بروتوكولا TLS 1.0 و1.1 مُهملان ويحتويان على نقاط ضعف معروفة (مثل BEAST وPOODLE).',
      evidence: `Handshake with maxVersion=TLSv1.1 succeeded → ${legacy.protocol} / ${legacy.cipher && legacy.cipher.name}`,
      fix: 'عطّل TLS 1.0 و1.1 واكتفِ بـ TLS 1.2 و1.3 مع مجموعات تشفير حديثة.' });
  } catch {
    /* مرفوض = جيد */
  }
}

async function loadMain(ctx) {
  if (ctx.main !== null) return ctx.main;
  if (ctx.httpsOk === null && !ctx.port) {
    try {
      ctx.counter.n++;
      await tlsProbe(ctx.ip, 443, ctx.host, {}, 5000);
      ctx.httpsOk = true;
    } catch {
      ctx.httpsOk = false;
    }
  }
  try {
    ctx.main = await fetchFollow(ctx.baseUrl + '/', { ip: ctx.ip, family: ctx.family, counter: ctx.counter });
  } catch (e) {
    ctx.main = false;
    ctx.mainError = e.message;
  }
  return ctx.main;
}

function headerList(h) {
  return Object.entries(h)
    .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(' | ') : v}`)
    .join('\n');
}

async function checkHeaders(ctx) {
  const res = await loadMain(ctx);
  if (!res) {
    ctx.add({ key: 'web:unreachable', check: 'headers', sev: 'i', title: 'تعذّر الوصول إلى خدمة الويب', location: ctx.baseUrl,
      desc: 'لم يستجب الهدف لطلب HTTP/HTTPS، لذلك تم تخطي فحوصات الويب.', evidence: ctx.mainError || '' });
    return;
  }
  const h = res.headers;
  const loc = res.url;
  const ev = `GET ${loc}\nHTTP ${res.status}\n` + trim(headerList(h), 1200);
  const isHttps = loc.startsWith('https:');
  const csp = h['content-security-policy'] || '';

  if (isHttps && !h['strict-transport-security']) {
    ctx.add({ key: 'hdr:hsts', check: 'headers', sev: 'm', title: 'غياب رأس HSTS', location: loc, cwe: 'CWE-319',
      desc: 'الموقع لا يفرض HTTPS عبر Strict-Transport-Security، ما يتيح هجمات خفض البروتوكول وسرقة الجلسات على الشبكات العامة.', evidence: ev,
      fix: 'أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains' });
  } else if (isHttps) {
    const m = /max-age=(\d+)/i.exec(h['strict-transport-security']);
    if (!m || Number(m[1]) < 15552000) {
      ctx.add({ key: 'hdr:hsts-short', check: 'headers', sev: 'l', title: 'مدة HSTS قصيرة', location: loc, cwe: 'CWE-319',
        desc: 'قيمة max-age أقل من 6 أشهر، ما يقلل فعالية الحماية.', evidence: 'Strict-Transport-Security: ' + h['strict-transport-security'],
        fix: 'اجعل max-age لا يقل عن 31536000 (سنة).' });
    }
  }
  if (!csp) {
    ctx.add({ key: 'hdr:csp', check: 'headers', sev: 'm', title: 'غياب سياسة أمان المحتوى (CSP)', location: loc, cwe: 'CWE-693',
      desc: 'بدون CSP لا توجد طبقة دفاع إضافية تحدّ من أثر ثغرات XSS وحقن المحتوى.', evidence: ev,
      fix: "عرّف سياسة مثل: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'" });
  } else if (/script-src[^;]*'unsafe-inline'/i.test(csp) || (!/script-src/i.test(csp) && /default-src[^;]*'unsafe-inline'/i.test(csp))) {
    ctx.add({ key: 'hdr:csp-unsafe', check: 'headers', sev: 'l', title: "سياسة CSP تسمح بـ 'unsafe-inline' للسكربتات", location: loc, cwe: 'CWE-693',
      desc: 'السماح بالسكربتات المضمّنة يُضعف حماية CSP ضد XSS.', evidence: 'Content-Security-Policy: ' + trim(csp, 500),
      fix: "استبدل 'unsafe-inline' بـ nonce أو hash للسكربتات المضمّنة." });
  }
  if (!h['x-frame-options'] && !/frame-ancestors/i.test(csp)) {
    ctx.add({ key: 'hdr:xfo', check: 'headers', sev: 'm', title: 'الموقع قابل للتضمين في إطار (Clickjacking)', location: loc, cwe: 'CWE-1021',
      desc: 'غياب X-Frame-Options و frame-ancestors يسمح لمواقع خبيثة بتضمين صفحاتك وخداع المستخدمين للنقر.', evidence: ev,
      fix: "أضف X-Frame-Options: DENY أو Content-Security-Policy: frame-ancestors 'self'" });
  }
  if (String(h['x-content-type-options'] || '').toLowerCase() !== 'nosniff') {
    ctx.add({ key: 'hdr:xcto', check: 'headers', sev: 'l', title: 'غياب X-Content-Type-Options', location: loc, cwe: 'CWE-693',
      desc: 'قد يخمّن المتصفح نوع المحتوى ويفسّر ملفات كسكربتات.', evidence: ev, fix: 'أضف: X-Content-Type-Options: nosniff' });
  }
  if (!h['referrer-policy']) {
    ctx.add({ key: 'hdr:referrer', check: 'headers', sev: 'l', title: 'غياب Referrer-Policy', location: loc, cwe: 'CWE-200',
      desc: 'قد تتسرب روابط كاملة (بما فيها معاملات حساسة) إلى مواقع خارجية عبر رأس Referer.', evidence: ev,
      fix: 'أضف: Referrer-Policy: strict-origin-when-cross-origin' });
  }
  if (!h['permissions-policy']) {
    ctx.add({ key: 'hdr:permissions', check: 'headers', sev: 'l', title: 'غياب Permissions-Policy', location: loc, cwe: 'CWE-693',
      desc: 'لا توجد قيود على وصول الصفحات المضمّنة إلى ميزات المتصفح (الكاميرا، الموقع…).', evidence: ev,
      fix: 'أضف مثلاً: Permissions-Policy: camera=(), microphone=(), geolocation=()' });
  }
}

async function checkWeb(ctx) {
  const res = await loadMain(ctx);
  if (!res) return;
  const base = new URL(res.url).origin;
  const baseIp = new URL(res.url).hostname === ctx.host ? ctx.ip : null;

  // 1) توجيه HTTP إلى HTTPS
  if (!ctx.port && ctx.httpsOk) {
    try {
      const r = await ctx.req(`http://${ctx.hostPort(80)}/`, { timeout: 5000 });
      const loc = r.headers.location || '';
      if (!(r.status >= 300 && r.status < 400 && /^https:/i.test(loc))) {
        ctx.add({ key: 'web:redirect', check: 'web', sev: 'm', title: 'لا يتم توجيه HTTP إلى HTTPS', location: `http://${ctx.host}/`, cwe: 'CWE-319',
          desc: 'يمكن للمستخدمين تصفح الموقع دون تشفير، ما يعرّض الجلسات والبيانات للاعتراض.',
          evidence: `GET http://${ctx.host}/\nHTTP ${r.status}${loc ? '\nLocation: ' + loc : ''}`,
          fix: 'أعد توجيه كل طلبات HTTP إلى HTTPS بالرمز 301 وفعّل HSTS.' });
      }
    } catch {
      /* المنفذ 80 مغلق = مقبول */
    }
  }

  // 2) ملفات تعريف الارتباط
  const cookies = [].concat(res.headers['set-cookie'] || []);
  const isHttps = res.url.startsWith('https:');
  for (const c of cookies) {
    const name = c.split('=')[0].trim();
    const attrs = c.toLowerCase();
    const issues = [];
    let sev = 'l';
    const sensitive = /sess|sid|token|auth|jwt|login|remember/i.test(name);
    if (isHttps && !/;\s*secure/.test(attrs)) issues.push('Secure'), (sev = 'm');
    if (!/;\s*httponly/.test(attrs)) issues.push('HttpOnly'), sensitive && (sev = 'm');
    if (!/;\s*samesite/.test(attrs)) issues.push('SameSite');
    if (issues.length) {
      ctx.add({ key: 'cookie:' + name, check: 'web', sev, title: `ملف تعريف الارتباط «${trim(name, 40)}» يفتقد علامات أمان`, location: `Set-Cookie: ${trim(name, 60)}`,
        cwe: issues.includes('Secure') ? 'CWE-614' : 'CWE-1004',
        desc: `العلامات المفقودة: ${issues.join('، ')}. قد يُسرق ملف الجلسة عبر XSS أو عبر اتصال غير مشفر، أو يُستخدم في هجمات CSRF.`,
        evidence: 'Set-Cookie: ' + trim(c.replace(/=([^;]{6})[^;]*/, '=$1…'), 300),
        fix: 'أضف Secure و HttpOnly و SameSite=Lax (أو Strict) لكل ملفات تعريف الجلسة.' });
    }
  }

  // 3) ملفات حساسة مكشوفة
  const probes = [
    { path: '/.git/HEAD', sev: 'c', title: 'مستودع Git مكشوف', cwe: 'CWE-538', test: (b) => /^ref: refs\//.test(b) || /^[0-9a-f]{40}\s*$/.test(b),
      desc: 'مجلد .git متاح للعامة؛ يمكن تنزيل الشيفرة المصدرية كاملة وأي أسرار محفوظة في سجل المستودع.', fix: 'امنع الوصول إلى المجلدات المخفية (/.*) من خادم الويب، ولا تنشر مجلد .git.' },
    { path: '/.env', sev: 'c', title: 'ملف الإعدادات ‎.env مكشوف', cwe: 'CWE-538', test: (b) => !/<html|<!doctype/i.test(b) && /^[A-Z][A-Z0-9_]*\s*=/m.test(b),
      desc: 'ملف .env يحتوي غالباً على كلمات مرور قواعد البيانات ومفاتيح API.', fix: 'احذف الملف من المجلد العام، وغيّر كل الأسرار الموجودة فيه فوراً.' },
    { path: '/wp-config.php.bak', sev: 'c', title: 'نسخة احتياطية من wp-config مكشوفة', cwe: 'CWE-530', test: (b) => /DB_PASSWORD|<\?php/.test(b),
      desc: 'نسخة احتياطية تكشف بيانات اتصال قاعدة البيانات.', fix: 'احذف النسخ الاحتياطية من المجلد العام وغيّر كلمات المرور.' },
    { path: '/backup.sql', sev: 'c', title: 'نسخة قاعدة بيانات مكشوفة', cwe: 'CWE-530', test: (b) => /CREATE TABLE|INSERT INTO/i.test(b) && !/<html/i.test(b),
      desc: 'ملف تفريغ قاعدة بيانات متاح للتنزيل.', fix: 'احذف الملف فوراً وخزّن النسخ الاحتياطية خارج المجلد العام.' },
    { path: '/server-status', sev: 'm', title: 'صفحة حالة Apache مكشوفة', cwe: 'CWE-200', test: (b) => /Apache Server Status/i.test(b),
      desc: 'تكشف الطلبات الجارية وعناوين العملاء وروابط داخلية.', fix: 'قيّد /server-status بعناوين داخلية فقط.' },
    { path: '/phpinfo.php', sev: 'm', title: 'صفحة phpinfo مكشوفة', cwe: 'CWE-200', test: (b) => /phpinfo\(\)|<title>PHP \d/i.test(b),
      desc: 'تكشف إعدادات PHP والمسارات ومتغيرات البيئة.', fix: 'احذف ملف phpinfo من الخادم.' },
    { path: '/.DS_Store', sev: 'l', title: 'ملف ‎.DS_Store مكشوف', cwe: 'CWE-538', test: (b) => b.includes('Bud1'),
      desc: 'يكشف أسماء الملفات والمجلدات في الخادم.', fix: 'احذف الملف وامنع الملفات المخفية.' }
  ];
  if (ctx.gentle) probes.splice(3);
  for (const p of probes) {
    try {
      const r = await request(base + p.path, { ip: baseIp || (await hostIp(base)), family: ctx.family, counter: ctx.counter, timeout: 6000, maxBody: 16 * 1024 });
      if (r.status === 200 && p.test(r.body)) {
        ctx.add({ key: 'file:' + p.path, check: 'web', sev: p.sev, title: p.title, location: base + p.path, cwe: p.cwe, desc: p.desc,
          evidence: `GET ${p.path}\nHTTP 200\n\n` + trim(redact(r.body), 300), fix: p.fix });
      }
    } catch {}
  }

  // 4) عرض محتويات المجلد
  if (/<title>Index of \//i.test(res.body)) {
    ctx.add({ key: 'web:dirlist', check: 'web', sev: 'm', title: 'عرض محتويات المجلدات مفعّل', location: res.url, cwe: 'CWE-548',
      desc: 'يمكن لأي زائر استعراض الملفات الموجودة على الخادم.', evidence: trim(res.body, 300), fix: 'عطّل Directory Listing (Options -Indexes في Apache، autoindex off في nginx).' });
  }

  // 5) CORS
  try {
    const origin = 'https://dir3-cors-probe.example';
    const r = await request(res.url, { ip: baseIp || (await hostIp(base)), family: ctx.family, counter: ctx.counter, headers: { Origin: origin }, timeout: 6000, maxBody: 1024 });
    const acao = r.headers['access-control-allow-origin'];
    const acac = String(r.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    if (acao === origin || acao === 'null') {
      ctx.add({ key: 'web:cors', check: 'web', sev: acac ? 'h' : 'm', title: 'سياسة CORS تعكس أي نطاق', location: res.url, cwe: 'CWE-942',
        desc: acac ? 'الخادم يقبل أي نطاق مع السماح بإرسال بيانات الاعتماد، ما يتيح لمواقع خبيثة قراءة بيانات المستخدمين المسجّلين.' : 'الخادم يعكس قيمة Origin لأي نطاق.',
        evidence: `Origin: ${origin}\n→ Access-Control-Allow-Origin: ${acao}\n→ Access-Control-Allow-Credentials: ${acac}`,
        fix: 'استخدم قائمة سماح ثابتة للنطاقات الموثوقة ولا تعكس ترويسة Origin.' });
    } else if (acao === '*' && acac) {
      ctx.add({ key: 'web:cors-wild', check: 'web', sev: 'l', title: 'CORS مفتوح لكل النطاقات', location: res.url, cwe: 'CWE-942',
        desc: 'Access-Control-Allow-Origin: * مع بيانات اعتماد — إعداد غير متسق.', evidence: `Access-Control-Allow-Origin: *`, fix: 'حدّد النطاقات المسموح بها صراحةً.' });
    }
  } catch {}
}

const ipCache = new Map();
async function hostIp(origin) {
  const h = new URL(origin).hostname;
  if (!ipCache.has(h)) ipCache.set(h, (await require('./targets').resolveHost(h)).address);
  return ipCache.get(h);
}

function redact(s) {
  return s.replace(/(PASS(WORD)?|SECRET|KEY|TOKEN)(\W*[=:]\W*)(\S{2})\S*/gi, '$1$3$4••••••');
}

async function checkComponents(ctx) {
  const res = await loadMain(ctx);
  if (!res) return;
  const h = res.headers;
  const loc = res.url;
  const banners = [];
  if (h.server) banners.push(['Server', h.server]);
  if (h['x-powered-by']) banners.push(['X-Powered-By', h['x-powered-by']]);
  if (h['x-aspnet-version']) banners.push(['X-AspNet-Version', h['x-aspnet-version']]);
  if (h['x-aspnetmvc-version']) banners.push(['X-AspNetMvc-Version', h['x-aspnetmvc-version']]);
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(res.body || '');
  if (gen) banners.push(['meta generator', gen[1]]);

  const versioned = banners.filter(([, v]) => /\d+\.\d+/.test(v));
  if (versioned.length) {
    ctx.add({ key: 'comp:banner', check: 'components', sev: 'l', title: 'كشف إصدارات البرمجيات', location: loc, cwe: 'CWE-200',
      desc: 'تكشف الاستجابة أسماء وإصدارات المكونات المستخدمة، ما يسهّل على المهاجم البحث عن ثغرات معروفة لها.',
      evidence: versioned.map(([k, v]) => `${k}: ${v}`).join('\n'),
      fix: 'أخفِ الإصدارات (server_tokens off في nginx، ServerTokens Prod في Apache، expose_php = Off في PHP) واحذف X-Powered-By.' });
  } else if (h['x-powered-by']) {
    ctx.add({ key: 'comp:powered', check: 'components', sev: 'l', title: 'رأس X-Powered-By يكشف التقنية المستخدمة', location: loc, cwe: 'CWE-200',
      desc: 'يكشف إطار العمل المستخدم في الخادم.', evidence: 'X-Powered-By: ' + h['x-powered-by'], fix: 'احذف رأس X-Powered-By.' });
  }

  const all = banners.map(([, v]) => v).join(' ');
  for (const o of OUTDATED) {
    const m = o.re.exec(all);
    if (!m) continue;
    const ver = [Number(m[1]), Number(m[2]), Number(m[3] || 0)];
    if (cmpVer(ver, o.min) < 0) {
      ctx.add({ key: 'comp:outdated:' + o.name, check: 'components', sev: 'm', title: `إصدار قديم من ${o.name} (${ver.join('.')})`, location: loc, cwe: 'CWE-1104',
        desc: `الإصدار المكتشف أقدم من ${o.min.join('.')}، وقد يكون منتهي الدعم أو يحتوي على ثغرات معروفة (CVE).`,
        evidence: m[0], fix: `حدّث ${o.name} إلى أحدث إصدار مستقر مدعوم وراجع نشرات الأمان الخاصة به.` });
    }
  }
}

async function txt(name) {
  try {
    return (await dns.resolveTxt(name)).map((r) => r.join(''));
  } catch {
    return [];
  }
}

async function checkDns(ctx) {
  if (ctx.isIp) return;
  const labels = ctx.host.split('.');
  const candidates = [ctx.host];
  if (labels.length > 2) candidates.push(labels.slice(1).join('.'));
  let domain = ctx.host;
  let spf = null;
  for (const d of candidates) {
    ctx.counter.n++;
    const recs = await txt(d);
    const s = recs.find((r) => /^v=spf1/i.test(r));
    if (s) {
      spf = s;
      domain = d;
      break;
    }
  }
  let mx = [];
  try {
    ctx.counter.n++;
    mx = await dns.resolveMx(domain);
  } catch {}

  if (!spf) {
    ctx.add({ key: 'dns:spf', check: 'dns', sev: mx.length ? 'm' : 'l', title: 'لا يوجد سجل SPF', location: domain, cwe: 'CWE-290',
      desc: 'بدون SPF يمكن لأي خادم إرسال رسائل بريد تنتحل نطاقك (تصيّد احتيالي).', evidence: `TXT ${domain} → no v=spf1 record`,
      fix: 'أضف سجل TXT مثل: v=spf1 include:<مزود البريد> -all' });
  } else if (/[+?]all\b/i.test(spf)) {
    ctx.add({ key: 'dns:spf-weak', check: 'dns', sev: /\+all/i.test(spf) ? 'h' : 'm', title: 'سجل SPF متساهل', location: domain, cwe: 'CWE-290',
      desc: 'السياسة تسمح لأي خادم بالإرسال باسم النطاق.', evidence: spf, fix: 'استخدم ‎-all أو ‎~all في نهاية السجل.' });
  }

  ctx.counter.n++;
  const dmarc = (await txt('_dmarc.' + domain)).find((r) => /^v=DMARC1/i.test(r));
  if (!dmarc) {
    ctx.add({ key: 'dns:dmarc', check: 'dns', sev: mx.length ? 'm' : 'l', title: 'لا يوجد سجل DMARC', location: '_dmarc.' + domain, cwe: 'CWE-290',
      desc: 'بدون DMARC لا تُطبَّق سياسة على الرسائل المزيّفة ولا تصلك تقارير عنها.', evidence: `TXT _dmarc.${domain} → not found`,
      fix: 'أضف: _dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@' + domain + '"' });
  } else if (/;\s*p=none/i.test(dmarc)) {
    ctx.add({ key: 'dns:dmarc-none', check: 'dns', sev: 'l', title: 'سياسة DMARC في وضع المراقبة فقط', location: '_dmarc.' + domain, cwe: 'CWE-290',
      desc: 'p=none لا يمنع الرسائل المزيّفة.', evidence: dmarc, fix: 'انتقل تدريجياً إلى p=quarantine ثم p=reject.' });
  }

  try {
    ctx.counter.n++;
    const caa = await dns.resolveCaa(domain);
    if (!caa.length) throw new Error('none');
  } catch {
    ctx.add({ key: 'dns:caa', check: 'dns', sev: 'l', title: 'لا يوجد سجل CAA', location: domain, cwe: 'CWE-295',
      desc: 'سجل CAA يحدد الجهات المسموح لها بإصدار شهادات لنطاقك ويقلل خطر الشهادات غير المصرّح بها.', evidence: `CAA ${domain} → not found`,
      fix: 'أضف سجل CAA مثل: 0 issue "letsencrypt.org"' });
  }
}

/* ---------------------------------- التشغيل ---------------------------------- */

const RUNNERS = {
  ports: (ctx) => checkPorts(ctx, SCAN_TYPES[ctx.scan.type] ? SCAN_TYPES[ctx.scan.type].ports : 'quick'),
  tls: checkTls,
  headers: checkHeaders,
  web: checkWeb,
  components: checkComponents,
  dns: checkDns
};
const ORDER = ['ports', 'tls', 'headers', 'web', 'components', 'dns'];

function scoreOf(findings) {
  const w = { c: 25, h: 10, m: 4, l: 1, i: 0 };
  const penalty = findings.filter((f) => f.status !== 'false_positive').reduce((s, f) => s + w[f.sev], 0);
  return Math.max(0, Math.round(100 - penalty));
}

/**
 * ينفذ الفحص. onProgress(progress, stepLabel) تُستدعى بعد كل خطوة.
 */
async function runScan(scan, resolved, onProgress) {
  const ctx = new Context(scan, resolved);
  const steps = ORDER.filter((c) => scan.checks.includes(c));
  for (let i = 0; i < steps.length; i++) {
    onProgress(Math.round((i / steps.length) * 100), CHECKS[steps[i]]);
    try {
      await RUNNERS[steps[i]](ctx);
    } catch (e) {
      ctx.add({ key: 'err:' + steps[i], check: steps[i], sev: 'i', title: `تعذّر إكمال «${CHECKS[steps[i]]}»`, desc: 'حدث خطأ أثناء هذه الخطوة.', evidence: String(e && e.message) });
    }
  }
  const rank = { c: 0, h: 1, m: 2, l: 3, i: 4 };
  ctx.findings.sort((a, b) => rank[a.sev] - rank[b.sev] || b.cvss - a.cvss);
  return { findings: ctx.findings, requests: ctx.counter.n, ip: ctx.ip };
}

module.exports = { runScan, scoreOf, SCAN_TYPES, CHECKS };
