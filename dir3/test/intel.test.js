'use strict';
// اختبار كشف المكونات، اللافتات، ومطابقة CVE عبر خوادم وهمية تحاكي NVD وCISA KEV وFIRST EPSS

const { test, before, after } = require('node:test');
const assert = require('node:assert');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

let mock, mockUrl, vulndb;
const nvdCalls = [];

const NVD_RESP = {
  resultsPerPage: 2,
  startIndex: 0,
  totalResults: 2,
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2021-23017',
        published: '2021-06-01T13:15:07.853',
        vulnStatus: 'Analyzed',
        descriptions: [{ lang: 'en', value: 'A security issue in nginx resolver...' }],
        metrics: { cvssMetricV31: [{ cvssData: { version: '3.1', baseScore: 7.7, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:L/A:H' } }] },
        weaknesses: [{ description: [{ lang: 'en', value: 'CWE-193' }] }],
        references: [{ url: 'http://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html', tags: ['Patch'] }]
      }
    },
    {
      cve: {
        id: 'CVE-2099-0001',
        published: '2023-01-01T00:00:00',
        descriptions: [{ lang: 'en', value: 'Fake RCE' }],
        metrics: { cvssMetricV31: [{ cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N' } }] },
        weaknesses: [],
        references: [{ url: 'https://example.org/exploit', tags: ['Exploit'] }]
      }
    }
  ]
};

before(async () => {
  mock = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    res.setHeader('Content-Type', 'application/json');
    if (u.pathname === '/nvd') {
      nvdCalls.push(u.searchParams.get('virtualMatchString'));
      const ok = /f5:nginx:1\.18\.0$/.test(u.searchParams.get('virtualMatchString'));
      return res.end(JSON.stringify(ok ? NVD_RESP : { resultsPerPage: 0, totalResults: 0, vulnerabilities: [] }));
    }
    if (u.pathname === '/kev') return res.end(JSON.stringify({ vulnerabilities: [{ cveID: 'CVE-2099-0001', dateAdded: '2024-01-01', requiredAction: 'Apply updates', knownRansomwareCampaignUse: 'Known' }] }));
    if (u.pathname === '/epss') return res.end(JSON.stringify({ data: [{ cve: 'CVE-2021-23017', epss: '0.0123', percentile: '0.85' }, { cve: 'CVE-2099-0001', epss: '0.97', percentile: '0.999' }] }));
    res.statusCode = 404;
    res.end('{}');
  });
  await new Promise((r) => mock.listen(0, '127.0.0.1', r));
  mockUrl = `http://127.0.0.1:${mock.address().port}`;
  process.env.DIR3_NVD_URL = mockUrl + '/nvd';
  process.env.DIR3_KEV_URL = mockUrl + '/kev';
  process.env.DIR3_EPSS_URL = mockUrl + '/epss';
  vulndb = require('../src/vulndb');
  vulndb.init(fs.mkdtempSync(path.join(os.tmpdir(), 'dir3-vdb-')));
});

after(() => mock.close());

test('كشف المكونات من رؤوس HTTP والصفحة', () => {
  const { fromHttp } = require('../src/components');
  const c = fromHttp({
    headers: { server: 'Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f', 'x-powered-by': 'PHP/7.4.3' },
    body: '<meta name="generator" content="WordPress 5.8.1"><script src="/js/jquery-3.4.1.min.js"></script>'
  });
  const m = Object.fromEntries(c.map((x) => [x.product, x.version]));
  assert.deepStrictEqual(m, { apache: '2.4.41', php: '7.4.3', openssl: '1.1.1f', wordpress: '5.8.1', jquery: '3.4.1' });
});

test('تحليل لافتات SSH وFTP وMySQL', () => {
  const { parseBanner } = require('../src/components');
  assert.deepStrictEqual(parseBanner(22, Buffer.from('SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n')).comps, [{ product: 'openssh', version: '8.2p1' }]);
  assert.deepStrictEqual(parseBanner(21, Buffer.from('220 (vsFTPd 3.0.3)\r\n')).comps, [{ product: 'vsftpd', version: '3.0.3' }]);
  const my = Buffer.concat([Buffer.from([0x4a, 0, 0, 0, 0x0a]), Buffer.from('5.7.33-0ubuntu0.18.04.1'), Buffer.from([0])]);
  assert.deepStrictEqual(parseBanner(3306, my).comps, [{ product: 'mysql', version: '5.7.33' }]);
  const vulnmod = require('../src/vulndb');
  assert.strictEqual(vulnmod.cpeVersion('openssh', '8.2p1'), '8.2:p1');
});

test('تحويل IPv6 لاستعلام ASN', () => {
  const { reverseV6 } = require('../src/intel');
  assert.strictEqual(reverseV6('2001:db8::1'), '1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2');
});

test('مطابقة CVE مع NVD وKEV وEPSS', async () => {
  const r = await vulndb.lookup({ product: 'nginx', version: '1.18.0' });
  assert.strictEqual(r.cves.length, 2);
  const [first, second] = r.cves;
  assert.strictEqual(first.id, 'CVE-2099-0001', 'KEV يأتي أولاً');
  assert.ok(first.kev && first.kev.ransomware);
  assert.strictEqual(first.epss, 0.97);
  assert.ok(first.exploitRef);
  assert.strictEqual(second.cvss, 7.7);
  assert.strictEqual(second.cwe, 'CWE-193');
  // الاستعلام الثاني من الذاكرة المؤقتة
  const before = nvdCalls.length;
  await vulndb.lookup({ product: 'nginx', version: '1.18.0' });
  assert.strictEqual(nvdCalls.length, before);
});
