'use strict';
// كشف IP ومعلومات الاستضافة: سجلات DNS، الاسم العكسي، ASN، مالك الشبكة (RDAP)، وكشف CDN/WAF

const dns = require('node:dns').promises;
const net = require('node:net');
const { getJson } = require('./httpjson');
const { isPrivateIp } = require('./targets');

const RDAP = () => process.env.DIR3_RDAP_URL || 'https://rdap.org';

function reverseV4(ip) {
  return ip.split('.').reverse().join('.');
}
function reverseV6(ip) {
  // توسيع العنوان إلى 32 خانة ست عشرية ثم عكسها
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const full = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t].map((x) => x.padStart(4, '0')).join('');
  return full.split('').reverse().join('.');
}

async function txt(name) {
  try {
    return (await dns.resolveTxt(name)).map((r) => r.join(''));
  } catch {
    return [];
  }
}

/** ASN عبر خدمة Team Cymru القائمة على DNS */
async function asnLookup(ip) {
  const q = net.isIPv4(ip) ? `${reverseV4(ip)}.origin.asn.cymru.com` : `${reverseV6(ip)}.origin6.asn.cymru.com`;
  const rec = (await txt(q))[0];
  if (!rec) return null;
  const [asn, prefix, country, registry, allocated] = rec.split('|').map((s) => s.trim());
  const first = asn.split(' ')[0];
  let name = '';
  const n = (await txt(`AS${first}.asn.cymru.com`))[0];
  if (n) name = n.split('|').pop().trim();
  return { asn: Number(first), prefix, country, registry: (registry || '').toUpperCase(), allocated, name };
}

function vcardField(entity, field) {
  const card = entity && entity.vcardArray && entity.vcardArray[1];
  if (!Array.isArray(card)) return '';
  const row = card.find((r) => r[0] === field);
  return row ? String(row[3]) : '';
}

function findEntity(entities, role, depth = 0) {
  for (const e of entities || []) {
    if ((e.roles || []).includes(role)) return e;
    if (depth < 2) {
      const sub = findEntity(e.entities, role, depth + 1);
      if (sub) return sub;
    }
  }
  return null;
}

/** مالك الشبكة عبر بروتوكول RDAP (بديل WHOIS الحديث) */
async function rdapLookup(ip) {
  const d = await getJson(`${RDAP()}/ip/${encodeURIComponent(ip)}`, { timeout: 15000 });
  const owner = findEntity(d.entities, 'registrant') || findEntity(d.entities, 'administrative') || (d.entities || [])[0];
  const abuse = findEntity(d.entities, 'abuse');
  const cidrs = (d.cidr0_cidrs || []).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
  return {
    name: d.name || '',
    handle: d.handle || '',
    range: d.startAddress && d.endAddress ? `${d.startAddress} – ${d.endAddress}` : '',
    cidr: cidrs.join(', '),
    country: d.country || '',
    type: d.type || '',
    org: vcardField(owner, 'fn'),
    abuseEmail: vcardField(abuse, 'email'),
    registered: ((d.events || []).find((e) => e.eventAction === 'registration') || {}).eventDate || ''
  };
}

const CDN_SIGNS = [
  ['Cloudflare', (h) => h['cf-ray'] || /cloudflare/i.test(h.server || ''), /CLOUDFLARE/i],
  ['Amazon CloudFront', (h) => h['x-amz-cf-id'] || /cloudfront/i.test(h.via || ''), /CLOUDFRONT/i],
  ['Akamai', (h) => /akamai/i.test(h.server || '') || h['x-akamai-transformed'], /AKAMAI/i],
  ['Fastly', (h) => h['x-fastly-request-id'] || /fastly/i.test(h['x-served-by'] || '') || /varnish/i.test(h.via || '') && h['x-served-by'], /FASTLY/i],
  ['Sucuri WAF', (h) => h['x-sucuri-id'], /SUCURI/i],
  ['Imperva / Incapsula', (h) => h['x-iinfo'] || /incap_ses/i.test(String(h['set-cookie'] || '')), /INCAPSULA|IMPERVA/i],
  ['Azure Front Door', (h) => h['x-azure-ref'], /MICROSOFT/i],
  ['Vercel', (h) => h['x-vercel-id'], null],
  ['Netlify', (h) => h['x-nf-request-id'], null],
  ['Google Cloud CDN', (h) => /gfe|google/i.test(h.server || '') && h['x-goog-hash'] !== undefined, null]
];

function detectCdn(headers, ips) {
  const h = headers || {};
  for (const [name, test, asnRe] of CDN_SIGNS) {
    if (test(h)) return { name, via: 'headers' };
    if (asnRe && ips.some((x) => x.asn && asnRe.test(x.asn.name))) return { name, via: 'asn' };
  }
  return null;
}

/**
 * يجمع معلومات IP الكاملة للمضيف.
 * headers: رؤوس استجابة HTTP (اختياري) لكشف CDN/WAF.
 */
async function ipIntel(host, { primaryIp, headers, max = 8 } = {}) {
  let v4 = [];
  let v6 = [];
  const isIp = !!net.isIP(host);
  if (isIp) (net.isIPv4(host) ? v4 : v6).push(host);
  else {
    [v4, v6] = await Promise.all([dns.resolve4(host).catch(() => []), dns.resolve6(host).catch(() => [])]);
  }
  if (!v4.length && !v6.length && primaryIp) (net.isIPv4(primaryIp) ? v4 : v6).push(primaryIp);

  const ips = [...v4.map((ip) => ({ ip, version: 4 })), ...v6.map((ip) => ({ ip, version: 6 }))].slice(0, max);
  const errors = [];
  await Promise.all(
    ips.map(async (e) => {
      e.private = isPrivateIp(e.ip);
      e.primary = e.ip === primaryIp;
      e.ptr = await dns.reverse(e.ip).then((r) => r.slice(0, 3)).catch(() => []);
      if (e.private) return;
      e.asn = await asnLookup(e.ip).catch(() => null);
      try {
        e.rdap = await rdapLookup(e.ip);
      } catch (err) {
        e.rdap = null;
        errors.push(`RDAP ${e.ip}: ${err.message}`);
      }
    })
  );

  const extra = {};
  if (!isIp) {
    const [ns, mx, cname] = await Promise.all([
      dns.resolveNs(host).catch(() => []),
      dns.resolveMx(host).catch(() => []),
      dns.resolveCname(host).catch(() => [])
    ]);
    extra.nameservers = ns.slice(0, 6);
    extra.mx = mx.sort((a, b) => a.priority - b.priority).slice(0, 6).map((m) => `${m.priority} ${m.exchange}`);
    extra.cname = cname;
  }

  return { host, primary: primaryIp || (ips[0] && ips[0].ip) || null, ips, cdn: detectCdn(headers, ips), ...extra, errors, at: new Date().toISOString() };
}

module.exports = { ipIntel, detectCdn, reverseV6 };
