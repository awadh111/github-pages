/* أدوات DOM آمنة: كل نص يدخل عبر textContent، ولا يُستخدم innerHTML مع بيانات قادمة من النموذج أو الجهاز. */

const ICONS = {
  chat: 'M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z',
  shield: 'M12 3l8 3v6c0 4.5-3.2 8.3-8 9-4.8-.7-8-4.5-8-9V6l8-3z M9 12l2 2 4-4',
  device: 'M4 5h16v11H4zM2 19h20M9 16v3M15 16v3',
  cube: 'M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3zM4 7.5l8 4.5 8-4.5M12 12v9',
  gear: 'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z',
  send: 'M12 19V5M5 12l7-7 7 7',
  stop: 'M7 7h10v10H7z',
  plus: 'M12 5v14M5 12h14',
  trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13',
  copy: 'M9 9h11v11H9zM5 15V5h10',
  close: 'M6 6l12 12M18 6L6 18',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  image: 'M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4',
  refresh: 'M20 11a8 8 0 1 0 2 5.3M20 4v7h-7',
  folder: 'M3 6h6l2 2h10v11H3z',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  restore: 'M4 12a8 8 0 1 0 2.3-5.7M4 4v5h5',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  sun: 'M12 4V2M12 22v-2M4.9 4.9 3.5 3.5M20.5 20.5l-1.4-1.4M2 12h2M20 12h2M4.9 19.1l-1.4 1.4M20.5 3.5l-1.4 1.4M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z',
  check: 'M5 12l4 4 10-10',
  alert: 'M12 8v5M12 17h.01M10.3 3.9 2.6 17.3A2 2 0 0 0 4.3 20h15.4a2 2 0 0 0 1.7-2.7L13.7 3.9a2 2 0 0 0-3.4 0z',
  bolt: 'M13 2 4 14h7l-1 8 9-12h-7l1-8z',
  wifi: 'M2 9a15 15 0 0 1 20 0M5 13a10 10 0 0 1 14 0M8.5 16.5a5 5 0 0 1 7 0M12 20h.01',
  menu: 'M4 7h16M4 12h16M4 17h16',
  link: 'M10 14a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-1 1M14 10a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l1-1'
};

/** أيقونة SVG ثابتة من القائمة أعلاه */
export function icon(name, cls = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'i ' + cls);
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', ICONS[name] || ICONS.cube);
  svg.appendChild(p);
  return svg;
}

/**
 * إنشاء عنصر: el('div', {class:'x', onclick: fn, 'data-id': 1}, child1, 'نص', null)
 * الأبناء النصية تُضاف كنصوص حرفياً، والقيم null/false تُتجاهل.
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2), v);
    else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
    else if (v === true) node.setAttribute(k, '');
    else node.setAttribute(k, String(v));
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export const $ = (sel, root = document) => root.querySelector(sel);

export function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

export function toast(msg, kind = 'info') {
  const box = $('#toasts');
  const t = el('div', { class: 'toast' + (kind === 'error' ? ' error' : ''), role: kind === 'error' ? 'alert' : 'status', text: msg });
  box.appendChild(t);
  setTimeout(() => t.remove(), kind === 'error' ? 6000 : 3200);
}

export function fmtBytes(n) {
  if (!Number.isFinite(n) || n <= 0) return '0 بايت';
  const u = ['بايت', 'ك.ب', 'م.ب', 'ج.ب'];
  let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v.toFixed(0) : v.toFixed(v < 10 ? 1 : 0)) + ' ' + u[i];
}

export function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('ar-SA', { dateStyle: 'medium', timeStyle: 'short' });
}

export function timeAgo(ms) {
  const diff = Date.now() - ms;
  if (diff < 60e3) return 'الآن';
  if (diff < 3600e3) return `قبل ${Math.floor(diff / 60e3)} د`;
  if (diff < 86400e3) return `قبل ${Math.floor(diff / 3600e3)} س`;
  return new Date(ms).toLocaleDateString('ar-SA', { month: 'short', day: 'numeric' });
}

/**
 * نافذة تأكيد. تعرض قائمة العناصر (مثلاً ما سيُحذف) قبل التنفيذ.
 * تعيد true إذا وافق المستخدم.
 */
export function confirmModal({ title, body, items = [], confirmText = 'تأكيد', danger = false }) {
  return new Promise(resolve => {
    const prev = document.activeElement;
    const done = v => { backdrop.remove(); document.removeEventListener('keydown', onKey); prev?.focus?.(); resolve(v); };
    const onKey = e => { if (e.key === 'Escape') done(false); };
    const list = items.length ? el('div', { class: 'preview-list' }, items.map(t => el('div', { text: t }))) : null;
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'dlgTitle' },
      el('header', {}, el('h3', { id: 'dlgTitle', text: title })),
      el('div', { class: 'body' }, body ? el('p', { text: body, style: { margin: '0 0 10px' } }) : null, list),
      el('footer', {},
        el('button', { class: 'btn', type: 'button', text: 'إلغاء', onclick: () => done(false) }),
        el('button', { class: 'btn ' + (danger ? 'danger solid' : 'primary'), type: 'button', text: confirmText, onclick: () => done(true) })));
    const backdrop = el('div', { class: 'modal-backdrop', onclick: e => { if (e.target === backdrop) done(false); } }, modal);
    document.body.appendChild(backdrop);
    document.addEventListener('keydown', onKey);
    modal.querySelector('.btn.primary, .btn.danger')?.focus();
  });
}

/** نافذة تعرض نتيجة معاينة ثم تنفّذ (يفضّل استخدامها مع المعاينة من الخادم) */
export function openSheet(title, content, footerButtons = []) {
  return new Promise(resolve => {
    const done = v => { backdrop.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = e => { if (e.key === 'Escape') done(null); };
    const modal = el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true' },
      el('header', {}, el('h3', { text: title })),
      el('div', { class: 'body' }, content),
      el('footer', {}, footerButtons.map(b => el('button', { class: 'btn ' + (b.cls || ''), type: 'button', text: b.label, onclick: () => done(b.value) }))));
    const backdrop = el('div', { class: 'modal-backdrop', onclick: e => { if (e.target === backdrop) done(null); } }, modal);
    document.body.appendChild(backdrop);
    document.addEventListener('keydown', onKey);
  });
}
