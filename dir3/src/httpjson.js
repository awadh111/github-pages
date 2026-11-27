'use strict';
// طلبات JSON إلى الخدمات العامة (NVD، CISA، FIRST، RDAP)

const UA = 'Dir3-Scanner/1.1 (+https://github.com/awadh111/github-pages)';

async function getJson(url, { headers = {}, timeout = 20000 } = {}) {
  const res = await fetch(url, {
    headers: { 'User-Agent': UA, Accept: 'application/json, application/rdap+json', ...headers },
    signal: AbortSignal.timeout(timeout)
  });
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status} من ${new URL(url).host}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

module.exports = { getJson };
