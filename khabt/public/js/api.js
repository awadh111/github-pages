/* استدعاءات الخادم. الأخطاء تُرمى كـ Error برسالة عربية من الخادم. */

export async function api(path, { method = 'GET', body } = {}) {
  const opt = { method, headers: {} };
  if (body !== undefined) {
    opt.headers['Content-Type'] = 'application/json';
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(path, opt);
  let data = null;
  try { data = await r.json(); } catch { /* ليس JSON */ }
  if (!r.ok) {
    const err = new Error((data && data.error) || `خطأ ${r.status}`);
    err.status = r.status;
    throw err;
  }
  return data;
}

/**
 * يرسل طلباً ويقرأ الرد كأسطر NDJSON، ويستدعي onEvent لكل حدث.
 * يُرجع Promise تُحل عند انتهاء البث. signal يسمح بالإلغاء.
 */
export async function ndjson(path, body, onEvent, signal) {
  const r = await fetch(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal
  });
  if (!r.ok) {
    let msg = `خطأ ${r.status}`;
    try { msg = (await r.json()).error || msg; } catch { /* */ }
    throw new Error(msg);
  }
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      try { onEvent(JSON.parse(line)); } catch { /* سطر تالف */ }
    }
  }
  const tail = buf.trim();
  if (tail) { try { onEvent(JSON.parse(tail)); } catch { /* */ } }
}
