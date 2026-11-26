'use strict';
// تحليل الهدف والتحقق منه، مع حماية من فحص الشبكات الداخلية (SSRF)

const net = require('node:net');
const dns = require('node:dns').promises;

const HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*$/i;

function allowPrivate() {
  return process.argv.includes('--allow-private') || /^(1|true|yes)$/i.test(process.env.ALLOW_PRIVATE || '');
}

/** يحوّل مدخل المستخدم إلى { host, port, scheme } */
function parseTarget(input) {
  if (typeof input !== 'string') throw new TargetError('الهدف مطلوب');
  let raw = input.trim();
  if (!raw) throw new TargetError('الهدف مطلوب');
  if (raw.length > 300) throw new TargetError('الهدف طويل جداً');
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = 'https://' + raw;
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new TargetError('صيغة الهدف غير صحيحة');
  }
  if (!['http:', 'https:'].includes(url.protocol)) throw new TargetError('يُدعم http و https فقط');
  if (url.username || url.password) throw new TargetError('لا تضمّن بيانات الدخول في الرابط');
  let host = url.hostname.toLowerCase();
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1);
  if (!net.isIP(host) && !HOST_RE.test(host)) throw new TargetError('اسم النطاق غير صالح');
  return { host, scheme: url.protocol.replace(':', ''), port: url.port ? Number(url.port) : null };
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((a, o) => (a << 8) + Number(o), 0) >>> 0;
}

const V4_BLOCKS = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
].map(([b, m]) => [ipv4ToInt(b), m === 0 ? 0 : (~0 << (32 - m)) >>> 0]);

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const n = ipv4ToInt(ip);
    return V4_BLOCKS.some(([base, mask]) => ((n & mask) >>> 0) === base);
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
    if (mapped) return isPrivateIp(mapped[1]);
    if (lower === '::' || lower === '::1') return true;
    return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(lower) || lower.startsWith('2001:db8');
  }
  return true;
}

/** يحلّ اسم المضيف ويرفض العناوين الداخلية ما لم يُسمح بذلك */
async function resolveHost(host) {
  let addrs;
  if (net.isIP(host)) {
    addrs = [{ address: host, family: net.isIP(host) }];
  } else {
    try {
      addrs = await dns.lookup(host, { all: true, verbatim: true });
    } catch {
      throw new TargetError('تعذّر حل اسم النطاق: ' + host);
    }
  }
  if (!addrs.length) throw new TargetError('لا توجد عناوين لهذا النطاق');
  if (!allowPrivate() && addrs.some((a) => isPrivateIp(a.address))) {
    throw new TargetError('الهدف يشير إلى عنوان داخلي/خاص. فعّل ALLOW_PRIVATE=1 لفحص الشبكات الداخلية.');
  }
  const v4 = addrs.find((a) => a.family === 4);
  return v4 || addrs[0];
}

class TargetError extends Error {}

module.exports = { parseTarget, resolveHost, isPrivateIp, TargetError, allowPrivate };
