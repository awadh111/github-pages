'use strict';
// أدوات الشبكة: طلبات HTTP مثبّتة على عنوان IP محدّد، اتصال TCP، ومصافحة TLS

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { resolveHost } = require('./targets');

const UA = 'Dir3-Scanner/1.0 (+authorized security assessment)';

function pinnedLookup(ip, family) {
  return (hostname, opts, cb) => {
    if (typeof opts === 'function') cb = opts, opts = {};
    if (opts && opts.all) cb(null, [{ address: ip, family }]);
    else cb(null, ip, family);
  };
}

/**
 * طلب HTTP واحد (بدون تتبع التحويلات) إلى عنوان IP محدّد مسبقاً لمنع إعادة الربط DNS.
 * يعيد { status, headers, rawHeaders, body } أو يرمي خطأ.
 */
function request(urlStr, { ip, family = 4, method = 'GET', headers = {}, timeout = 8000, maxBody = 128 * 1024, counter } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlStr);
    const mod = url.protocol === 'https:' ? https : http;
    if (counter) counter.n++;
    const req = mod.request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: url.pathname + url.search,
        method,
        headers: { 'User-Agent': UA, Accept: '*/*', ...headers },
        lookup: pinnedLookup(ip, family),
        servername: net.isIP(url.hostname) ? undefined : url.hostname,
        rejectUnauthorized: false,
        timeout,
        agent: false
      },
      (res) => {
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size <= maxBody) chunks.push(c);
          else res.destroy();
        });
        const done = () =>
          resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.on('end', done);
        res.on('close', done);
        res.on('error', done);
      }
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

/** يتتبع التحويلات (حتى 4) مع التحقق من كل مضيف جديد */
async function fetchFollow(urlStr, opts = {}) {
  let current = urlStr;
  let ip = opts.ip;
  let family = opts.family || 4;
  let currentHost = new URL(current).hostname;
  const chain = [];
  for (let i = 0; i < 5; i++) {
    const res = await request(current, { ...opts, ip, family });
    chain.push({ url: current, status: res.status });
    if (res.status >= 300 && res.status < 400 && res.headers.location && i < 4) {
      const next = new URL(res.headers.location, current);
      if (!['http:', 'https:'].includes(next.protocol)) return { ...res, url: current, chain };
      if (next.hostname !== currentHost) {
        const r = await resolveHost(next.hostname);
        ip = r.address;
        family = r.family;
        currentHost = next.hostname;
      }
      current = next.toString();
      continue;
    }
    return { ...res, url: current, chain };
  }
  throw new Error('too many redirects');
}

function tcpProbe(ip, port, timeout = 1500) {
  return new Promise((resolve) => {
    const s = net.connect({ host: ip, port });
    let done = false;
    const finish = (open) => {
      if (done) return;
      done = true;
      s.destroy();
      resolve(open);
    };
    s.setTimeout(timeout, () => finish(false));
    s.once('connect', () => finish(true));
    s.once('error', () => finish(false));
  });
}

/** مصافحة TLS وإرجاع تفاصيل الشهادة والبروتوكول */
function tlsProbe(ip, port, servername, extra = {}, timeout = 7000) {
  return new Promise((resolve, reject) => {
    let s;
    try {
      s = tls.connect({
        host: ip,
        port,
        servername: net.isIP(servername) ? undefined : servername,
        rejectUnauthorized: false,
        ...extra
      });
    } catch (e) {
      return reject(e);
    }
    s.setTimeout(timeout, () => {
      s.destroy();
      reject(new Error('timeout'));
    });
    s.once('secureConnect', () => {
      const info = {
        authorized: s.authorized,
        authorizationError: s.authorizationError ? String(s.authorizationError) : null,
        protocol: s.getProtocol(),
        cipher: s.getCipher(),
        cert: s.getPeerCertificate(false)
      };
      s.end();
      resolve(info);
    });
    s.once('error', (e) => {
      s.destroy();
      reject(e);
    });
  });
}

module.exports = { request, fetchFollow, tcpProbe, tlsProbe };
