/*
 * مسارات /api/security/* — محلية فقط، وتتطلب JSON للكتابة (يمنع النماذج المزوّرة من مواقع أخرى).
 */
import { readJson, sendJson } from '../http/index.js';
import * as sec from '../security/service.js';

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const ids = v => (Array.isArray(v) ? v.map(String).slice(0, 2000) : []);

export async function handleSecurity(req, res, p, url) {
  const M = req.method;
  if (MUTATING.has(M) && !String(req.headers['content-type'] || '').startsWith('application/json')) {
    return sendJson(res, 415, { error: 'يجب إرسال الطلب بصيغة JSON' });
  }
  const sub = p.slice('/api/security'.length);
  const body = MUTATING.has(M) ? await readJson(req) : {};

  if (M === 'GET' && sub === '/status') return sendJson(res, 200, await sec.status());
  if (M === 'GET' && sub === '/threats') return sendJson(res, 200, { threats: sec.currentThreats() });
  if (M === 'GET' && sub === '/clean/categories') return sendJson(res, 200, { categories: sec.cleanCategoryList() });
  if (M === 'GET' && sub === '/quarantine') return sendJson(res, 200, { items: await sec.quarantineView() });
  if (M === 'GET' && sub === '/audit') return sendJson(res, 200, { entries: await sec.auditLog(url.searchParams.get('limit')) });

  if (M === 'POST' && sub === '/scan') {
    const kind = String(body.kind || '');
    if (!['quick', 'full', 'custom'].includes(kind)) return sendJson(res, 400, { error: 'نوع الفحص غير معروف' });
    return sendJson(res, 202, { job: await sec.startScan({ kind, path: String(body.path || '') }) });
  }
  if (M === 'POST' && sub === '/scan/cancel') return sendJson(res, 200, sec.cancelScan());

  if (M === 'POST' && sub === '/threats/dismiss') return sendJson(res, 200, sec.dismissThreats(ids(body.ids)));
  if (M === 'POST' && sub === '/threats/preview') {
    const action = String(body.action || '');
    return sendJson(res, 200, await sec.previewThreatAction({ ids: ids(body.ids), action }));
  }
  if (M === 'POST' && sub === '/threats/apply') return sendJson(res, 200, await sec.applyThreatAction(String(body.previewId || '')));

  if (M === 'POST' && sub === '/quarantine/restore') return sendJson(res, 200, await sec.restoreItem(String(body.id || '')));
  if (M === 'POST' && sub === '/quarantine/preview-purge') return sendJson(res, 200, await sec.previewPurge(ids(body.ids)));
  if (M === 'POST' && sub === '/quarantine/apply-purge') return sendJson(res, 200, await sec.applyPurge(String(body.previewId || '')));

  if (M === 'POST' && sub === '/clean/preview') return sendJson(res, 200, await sec.previewClean(ids(body.categories)));
  if (M === 'POST' && sub === '/clean/apply') return sendJson(res, 200, await sec.applyClean(String(body.previewId || '')));

  if (M === 'POST' && sub === '/signatures/update') return sendJson(res, 200, { results: await sec.updateSignatures() });
  if (M === 'POST' && sub === '/hashes') {
    const text = String(body.text || '').slice(0, 2_000_000);
    return sendJson(res, 200, await sec.importHashes(text));
  }

  return sendJson(res, 404, { error: 'مسار غير موجود' });
}
