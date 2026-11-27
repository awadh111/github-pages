'use strict';
// اكتشاف المكونات وإصداراتها: رؤوس HTTP، محتوى الصفحة، لافتات الخدمات (Banners)، وأداة Nmap

const net = require('node:net');
const { execFile } = require('node:child_process');

const HTTP_TOKENS = [
  [/\bnginx\/(\d+\.\d+(?:\.\d+)?)/i, 'nginx'],
  [/\bapache\/(\d+\.\d+(?:\.\d+)?)/i, 'apache'],
  [/\bphp\/(\d+\.\d+(?:\.\d+)?)/i, 'php'],
  [/\bopenssl\/(\d+\.\d+\.\d+[a-z]?)/i, 'openssl'],
  [/\bmicrosoft-iis\/(\d+\.\d+)/i, 'iis'],
  [/\blighttpd\/(\d+\.\d+(?:\.\d+)?)/i, 'lighttpd'],
  [/\bapache tomcat\/(\d+\.\d+(?:\.\d+)?)/i, 'tomcat']
];

/** المكونات من استجابة HTTP */
function fromHttp(res) {
  const out = [];
  const h = res.headers || {};
  const banner = [h.server, h['x-powered-by']].filter(Boolean).join(' ');
  for (const [re, product] of HTTP_TOKENS) {
    const m = re.exec(banner);
    if (m) out.push({ product, version: m[1], source: m.index < String(h.server || '').length ? 'Server' : 'X-Powered-By', raw: m[0] });
  }
  const body = res.body || '';
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(body) || /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i.exec(body);
  if (gen) {
    const wp = /WordPress (\d+\.\d+(?:\.\d+)?)/i.exec(gen[1]);
    const dr = /Drupal (\d+(?:\.\d+)*)/i.exec(gen[1]);
    if (wp) out.push({ product: 'wordpress', version: wp[1], source: 'meta generator', raw: gen[1] });
    if (dr) out.push({ product: 'drupal', version: dr[1], source: 'meta generator', raw: gen[1] });
  }
  const jq = /jquery[.-](\d+\.\d+\.\d+)(?:\.slim)?(?:\.min)?\.js/i.exec(body);
  if (jq) out.push({ product: 'jquery', version: jq[1], source: 'سكربت الصفحة', raw: jq[0] });
  const tc = /Apache Tomcat\/(\d+\.\d+\.\d+)/.exec(body);
  if (tc) out.push({ product: 'tomcat', version: tc[1], source: 'صفحة الخطأ', raw: tc[0] });
  return out;
}

/** يقرأ لافتة الخدمة (أول ما يرسله الخادم بعد الاتصال) */
function grabBanner(ip, port, timeout = 3000) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port });
    const chunks = [];
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      s.destroy();
      resolve(Buffer.concat(chunks));
    };
    s.setTimeout(timeout, finish);
    s.on('data', (c) => {
      chunks.push(c);
      if (Buffer.concat(chunks).length > 512 || /\n/.test(c.toString('latin1'))) finish();
    });
    s.on('error', finish);
    s.on('end', finish);
  });
}

/** يستخرج المنتج والإصدار من لافتة */
function parseBanner(port, buf) {
  const text = buf.toString('latin1');
  const line = text.split(/\r?\n/)[0].replace(/[^\x20-\x7e]/g, '').slice(0, 200);
  const comps = [];
  let m;
  if ((m = /OpenSSH[_-](\d+\.\d+(?:p\d+)?)/i.exec(text))) comps.push({ product: 'openssh', version: m[1] });
  if ((m = /vsFTPd (\d+\.\d+\.\d+)/i.exec(text))) comps.push({ product: 'vsftpd', version: m[1] });
  if ((m = /ProFTPD (\d+\.\d+\.\d+[a-z]?)/i.exec(text))) comps.push({ product: 'proftpd', version: m[1] });
  if ((m = /Exim (\d+\.\d+(?:\.\d+)?)/i.exec(text))) comps.push({ product: 'exim', version: m[1] });
  if ([3306].includes(port) && buf.length > 6) {
    // حزمة ترحيب MySQL: 4 بايت رأس + بايت البروتوكول + نص الإصدار
    const ver = buf.subarray(5, buf.indexOf(0, 5)).toString('latin1');
    if ((m = /^(\d+\.\d+\.\d+)-.*MariaDB/i.exec(ver))) comps.push({ product: 'mariadb', version: m[1] });
    else if ((m = /^(\d+\.\d+\.\d+)/.exec(ver))) comps.push({ product: 'mysql', version: m[1] });
    return { line: 'MySQL handshake: ' + ver.replace(/[^\x20-\x7e]/g, ''), comps };
  }
  return { line, comps };
}

/* ------------------------------- Nmap ------------------------------- */

let nmapPath;
function nmapAvailable() {
  if (nmapPath !== undefined) return Promise.resolve(nmapPath);
  const bin = process.env.NMAP_PATH || 'nmap';
  return new Promise((resolve) => {
    execFile(bin, ['--version'], { timeout: 8000, windowsHide: true }, (err, out) => {
      nmapPath = err ? null : { bin, version: (/Nmap version ([\d.]+)/.exec(out) || [])[1] || '?' };
      resolve(nmapPath);
    });
  });
}

function attr(tag, name) {
  const m = new RegExp(`\\b${name}="([^"]*)"`).exec(tag);
  return m ? m[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>') : '';
}

/** يشغّل Nmap لاكتشاف الخدمات وإصداراتها (-sV) ويحلّل مخرجات XML */
function runNmap(ip, { gentle = false, full = false } = {}) {
  if (!net.isIP(ip)) return Promise.reject(new Error('invalid ip'));
  const args = ['-sV', '-Pn', '-n', '--open', gentle ? '-T3' : '-T4', '--top-ports', full ? '1000' : '200', '--version-intensity', gentle ? '5' : '7', '--host-timeout', '600s', '-oX', '-', ip];
  return nmapAvailable().then(
    (nm) =>
      new Promise((resolve, reject) => {
        if (!nm) return reject(new Error('Nmap غير مثبت'));
        execFile(nm.bin, args, { timeout: 660e3, maxBuffer: 20 * 1024 * 1024, windowsHide: true }, (err, xml) => {
          if (err && !xml) return reject(err);
          const ports = [];
          const re = /<port protocol="(\w+)" portid="(\d+)">([\s\S]*?)<\/port>/g;
          let m;
          while ((m = re.exec(xml))) {
            const inner = m[3];
            if (!/<state state="open"/.test(inner)) continue;
            const svc = (/<service [^>]*>/.exec(inner) || [''])[0];
            const cpes = [...inner.matchAll(/<cpe>([^<]+)<\/cpe>/g)].map((x) => x[1]);
            ports.push({
              port: Number(m[2]),
              proto: m[1],
              service: attr(svc, 'name'),
              product: attr(svc, 'product'),
              version: attr(svc, 'version'),
              extra: attr(svc, 'extrainfo'),
              os: attr(svc, 'ostype'),
              cpes
            });
          }
          resolve({ ports, args: ['nmap', ...args].join(' '), version: nm.version });
        });
      })
  );
}

/** يحوّل CPE من Nmap (cpe:/a:vendor:product:version) إلى مكوّن */
function compFromCpe(cpe22, label) {
  const m = /^cpe:\/a:([^:]+):([^:]+):([^:]+)/.exec(cpe22);
  if (!m) return null;
  return { cpe: `cpe:2.3:a:${m[1]}:${m[2]}`, product: m[2], version: m[3], label: label || `${m[1]} ${m[2]}` };
}

module.exports = { fromHttp, grabBanner, parseBanner, nmapAvailable, runNmap, compFromCpe };
