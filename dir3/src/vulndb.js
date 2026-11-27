'use strict';
// قاعدة الثغرات المعروفة:
//  - NVD (المعهد الوطني الأمريكي للمعايير) : تفاصيل CVE ودرجات CVSS
//  - CISA KEV : الثغرات المستغلة فعلياً في الهجمات
//  - FIRST EPSS : احتمال استغلال الثغرة خلال 30 يوماً

const fs = require('node:fs');
const path = require('node:path');
const { getJson } = require('./httpjson');

const NVD = () => process.env.DIR3_NVD_URL || 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const KEV = () => process.env.DIR3_KEV_URL || 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS = () => process.env.DIR3_EPSS_URL || 'https://api.first.org/data/v1/epss';
const TTL = 24 * 3600e3;

/** المنتجات المدعومة ومعرّفات CPE الخاصة بها في NVD */
const PRODUCTS = {
  nginx: { label: 'nginx', cpes: ['cpe:2.3:a:f5:nginx', 'cpe:2.3:a:nginx:nginx'] },
  apache: { label: 'Apache HTTP Server', cpes: ['cpe:2.3:a:apache:http_server'] },
  tomcat: { label: 'Apache Tomcat', cpes: ['cpe:2.3:a:apache:tomcat'] },
  php: { label: 'PHP', cpes: ['cpe:2.3:a:php:php'] },
  openssl: { label: 'OpenSSL', cpes: ['cpe:2.3:a:openssl:openssl'] },
  iis: { label: 'Microsoft IIS', cpes: ['cpe:2.3:a:microsoft:internet_information_services'] },
  lighttpd: { label: 'lighttpd', cpes: ['cpe:2.3:a:lighttpd:lighttpd'] },
  wordpress: { label: 'WordPress', cpes: ['cpe:2.3:a:wordpress:wordpress'] },
  drupal: { label: 'Drupal', cpes: ['cpe:2.3:a:drupal:drupal'] },
  jquery: { label: 'jQuery', cpes: ['cpe:2.3:a:jquery:jquery'] },
  openssh: { label: 'OpenSSH', cpes: ['cpe:2.3:a:openbsd:openssh'] },
  vsftpd: { label: 'vsftpd', cpes: ['cpe:2.3:a:beasts:vsftpd'] },
  proftpd: { label: 'ProFTPD', cpes: ['cpe:2.3:a:proftpd:proftpd'] },
  exim: { label: 'Exim', cpes: ['cpe:2.3:a:exim:exim'] },
  mysql: { label: 'MySQL', cpes: ['cpe:2.3:a:oracle:mysql'] },
  mariadb: { label: 'MariaDB', cpes: ['cpe:2.3:a:mariadb:mariadb'] }
};

let cacheFile = null;
let cache = { nvd: {}, kev: null };

function init(dataDir) {
  cacheFile = path.join(dataDir, 'vulndb-cache.json');
  try {
    cache = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
    cache.nvd = cache.nvd || {};
  } catch {
    /* لا يوجد ذاكرة مؤقتة بعد */
  }
}

function saveCache() {
  if (!cacheFile) return;
  try {
    fs.writeFileSync(cacheFile, JSON.stringify(cache));
  } catch (e) {
    console.error('[vulndb] cache:', e.message);
  }
}

// NVD تسمح بـ 5 طلبات / 30 ثانية بدون مفتاح، و50 مع مفتاح
let nvdChain = Promise.resolve();
let lastNvd = 0;
function nvdThrottle(fn) {
  const gap = process.env.NVD_API_KEY ? 700 : 6500;
  const run = nvdChain.then(async () => {
    const wait = lastNvd + gap - Date.now();
    if (wait > 0 && !process.env.DIR3_NVD_URL) await new Promise((r) => setTimeout(r, wait));
    lastNvd = Date.now();
    return fn();
  });
  nvdChain = run.catch(() => {});
  return run;
}

function pickMetric(m = {}) {
  const v = (m.cvssMetricV40 || [])[0] || (m.cvssMetricV31 || [])[0] || (m.cvssMetricV30 || [])[0];
  if (v) return { score: v.cvssData.baseScore, severity: v.cvssData.baseSeverity, vector: v.cvssData.vectorString, version: v.cvssData.version };
  const v2 = (m.cvssMetricV2 || [])[0];
  if (v2) return { score: v2.cvssData.baseScore, severity: v2.baseSeverity, vector: v2.cvssData.vectorString, version: '2.0' };
  return { score: null, severity: 'UNKNOWN', vector: '', version: '' };
}

function parseNvd(data) {
  return (data.vulnerabilities || []).map(({ cve }) => {
    const metric = pickMetric(cve.metrics);
    const cwe = ((cve.weaknesses || [])[0] || { description: [] }).description.map((d) => d.value).find((v) => /^CWE-\d+/.test(v)) || '';
    return {
      id: cve.id,
      published: cve.published,
      status: cve.vulnStatus,
      description: ((cve.descriptions || []).find((d) => d.lang === 'en') || {}).value || '',
      cvss: metric.score,
      severity: metric.severity,
      vector: metric.vector,
      cvssVersion: metric.version,
      cwe,
      references: (cve.references || []).slice(0, 6).map((r) => ({ url: r.url, tags: r.tags || [] })),
      exploitRef: (cve.references || []).some((r) => (r.tags || []).includes('Exploit'))
    };
  });
}

async function nvdQuery(cpe) {
  const all = [];
  let start = 0;
  for (let page = 0; page < 3; page++) {
    const url = `${NVD()}?virtualMatchString=${encodeURIComponent(cpe)}&resultsPerPage=500&startIndex=${start}&noRejected`;
    const headers = process.env.NVD_API_KEY ? { apiKey: process.env.NVD_API_KEY } : {};
    const data = await nvdThrottle(() => getJson(url, { headers, timeout: 45000 }));
    all.push(...parseNvd(data));
    start += data.resultsPerPage || 0;
    if (!data.totalResults || start >= data.totalResults) break;
  }
  return all;
}

async function loadKev() {
  if (cache.kev && Date.now() - cache.kev.at < TTL) return cache.kev.items;
  const d = await getJson(KEV(), { timeout: 45000 });
  const items = {};
  for (const v of d.vulnerabilities || []) {
    items[v.cveID] = { added: v.dateAdded, ransomware: v.knownRansomwareCampaignUse === 'Known', action: v.requiredAction, due: v.dueDate, name: v.vulnerabilityName };
  }
  cache.kev = { at: Date.now(), items };
  saveCache();
  return items;
}

async function loadEpss(ids) {
  const out = {};
  for (let i = 0; i < ids.length; i += 100) {
    const d = await getJson(`${EPSS()}?cve=${ids.slice(i, i + 100).join(',')}`, { timeout: 20000 });
    for (const r of d.data || []) out[r.cve] = { epss: Number(r.epss), percentile: Number(r.percentile) };
  }
  return out;
}

/** يحوّل الإصدار إلى صيغة CPE (مثلاً OpenSSH 8.2p1 → 8.2:p1) */
function cpeVersion(product, version) {
  const v = String(version).trim();
  if (product === 'openssh') {
    const m = /^(\d+\.\d+)(p\d+)?/.exec(v);
    return m ? m[1] + (m[2] ? ':' + m[2] : '') : null;
  }
  const m = /^\d+(\.\d+){0,3}[a-z]?/i.exec(v);
  return m ? m[0] : null;
}

/**
 * يبحث عن الثغرات المعروفة لمكوّن.
 * comp: { product, version } أو { cpe: 'cpe:2.3:a:vendor:product', version, label }
 */
async function lookup(comp) {
  const def = PRODUCTS[comp.product];
  const cpes = comp.cpe ? [comp.cpe] : def ? def.cpes : [];
  const ver = cpeVersion(comp.product, comp.version);
  if (!cpes.length || !ver) return { cves: [], skipped: true };
  const key = `${cpes[0]}:${ver}`;
  const hit = cache.nvd[key];
  let cves;
  if (hit && Date.now() - hit.at < TTL) cves = hit.cves;
  else {
    cves = [];
    const seen = new Set();
    for (const c of cpes) {
      for (const v of await nvdQuery(`${c}:${ver}`)) if (!seen.has(v.id) && seen.add(v.id)) cves.push(v);
      if (cves.length) break;
    }
    cache.nvd[key] = { at: Date.now(), cves };
    saveCache();
  }

  const notes = [];
  let kev = {};
  let epss = {};
  try {
    kev = await loadKev();
  } catch (e) {
    notes.push('تعذّر تحميل قائمة CISA KEV: ' + e.message);
  }
  try {
    if (cves.length) epss = await loadEpss(cves.map((c) => c.id));
  } catch (e) {
    notes.push('تعذّر تحميل درجات EPSS: ' + e.message);
  }

  const enriched = cves.map((c) => ({ ...c, kev: kev[c.id] || null, epss: epss[c.id] ? epss[c.id].epss : null, epssPercentile: epss[c.id] ? epss[c.id].percentile : null }));
  enriched.sort((a, b) => !!b.kev - !!a.kev || (b.cvss || 0) - (a.cvss || 0) || (b.epss || 0) - (a.epss || 0));
  return { cves: enriched, notes, cpe: `${cpes[0]}:${ver}` };
}

module.exports = { init, lookup, PRODUCTS, cpeVersion };
