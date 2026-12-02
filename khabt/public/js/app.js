/* خبت — الهيكل الرئيسي: التوجيه بين الأقسام، القائمة الجانبية، المظهر، شارة التهديدات. */
import { api } from './api.js';
import { el, $, icon, toast, confirmModal, clear } from './dom.js';
import * as chat from './views/chat.js';
import * as protection from './views/protection.js';
import * as device from './views/device.js';
import * as models from './views/models.js';
import * as settings from './views/settings.js';

const VIEWS = { chat, protection, device, models, settings };
const TITLES = { chat: 'المحادثات', protection: 'الحماية والتنظيف', device: 'الجهاز والتطبيقات', models: 'النماذج', settings: 'الإعدادات' };

const ctx = {
  navigate: (hash) => { location.hash = hash; },
  setTopbar(nodes) { clear($('#topbarContent')).append(...[].concat(nodes || [])); },
  refreshConversations: () => loadConversations(),
  refreshThreatBadge: () => loadThreatBadge(),
  state: { convId: null }
};

let currentUnmount = null;

/* ───────── المظهر ───────── */
const THEME_KEY = 'khabt-theme';
function applyTheme(mode) {
  const root = document.documentElement;
  if (mode === 'light' || mode === 'dark') root.dataset.theme = mode;
  else delete root.dataset.theme;
  const dark = mode === 'dark' || (mode !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches);
  const btn = $('#themeBtn');
  clear(btn).append(icon(dark ? 'sun' : 'moon'));
  btn.title = dark ? 'الوضع الفاتح' : 'الوضع الداكن';
  btn.setAttribute('aria-label', btn.title);
}
function nextTheme() {
  const cur = document.documentElement.dataset.theme || 'auto';
  const dark = matchMedia('(prefers-color-scheme: dark)').matches;
  const isDark = cur === 'dark' || (cur === 'auto' && dark);
  return isDark ? 'light' : 'dark';
}
function initTheme() {
  let saved = 'auto';
  try { saved = localStorage.getItem(THEME_KEY) || 'auto'; } catch { /* تخزين محجوب */ }
  applyTheme(saved);
  $('#themeBtn').addEventListener('click', () => {
    const m = nextTheme();
    try { localStorage.setItem(THEME_KEY, m); } catch { /* */ }
    applyTheme(m);
  });
  matchMedia('(prefers-color-scheme: dark)').addEventListener?.('change', () => applyTheme(document.documentElement.dataset.theme || 'auto'));
}

/* ───────── القائمة الجانبية ───────── */
function setMenu(open) {
  $('#sidebar').classList.toggle('open', open);
  $('#scrim').hidden = !open;
  $('#menuBtn').setAttribute('aria-expanded', String(open));
}

let convCache = [];
async function loadConversations() {
  try { convCache = await api('/api/conversations'); } catch { convCache = []; }
  renderConversations();
}

function renderConversations() {
  const q = ($('#convSearch').value || '').trim().toLowerCase();
  const list = $('#convList');
  clear(list);
  const items = convCache.filter(c => !q || (c.title || '').toLowerCase().includes(q));
  if (!items.length) {
    list.appendChild(el('div', { class: 'empty small', text: q ? 'لا نتائج' : 'لا توجد محادثات بعد' }));
    return;
  }
  for (const c of items) {
    const current = ctx.state.convId === c.id;
    list.appendChild(el('div', { class: 'conv-item', role: 'group' },
      el('a', { href: '#/chat/' + c.id, 'aria-current': current ? 'true' : null, title: c.title, text: c.title || 'محادثة' }),
      el('button', {
        class: 'btn ghost icon', type: 'button', title: 'حذف المحادثة', 'aria-label': 'حذف المحادثة ' + (c.title || ''),
        onclick: async () => {
          if (!await confirmModal({ title: 'حذف المحادثة؟', body: c.title, confirmText: 'حذف', danger: true })) return;
          try {
            await api('/api/conversations/' + c.id, { method: 'DELETE' });
            if (ctx.state.convId === c.id) { ctx.state.convId = null; location.hash = '#/chat'; }
            await loadConversations();
          } catch (e) { toast(e.message, 'error'); }
        }
      }, icon('trash'))));
  }
}

async function loadThreatBadge() {
  try {
    const s = await api('/api/security/status');
    const b = $('#threatBadge');
    b.hidden = !s.threats;
    b.textContent = s.threats ? String(s.threats) : '';
    b.setAttribute('aria-label', s.threats + ' تهديدات بانتظار المراجعة');
  } catch { /* الخادم غير متاح */ }
}

/* ───────── التوجيه ───────── */
function parseHash() {
  const h = location.hash.replace(/^#\/?/, '');
  const [name, ...rest] = h.split('/');
  return { name: VIEWS[name] ? name : 'chat', arg: rest.join('/') };
}

async function render() {
  const { name, arg } = parseHash();
  if (currentUnmount) { try { currentUnmount(); } catch { /* */ } currentUnmount = null; }
  document.querySelectorAll('[data-nav]').forEach(a => a.setAttribute('aria-current', a.dataset.nav === name ? 'page' : 'false'));
  $('#pageTitle').textContent = TITLES[name];
  document.title = TITLES[name] + ' — خبت';
  if (name !== 'chat') ctx.state.convId = null;
  setMenu(false);
  const view = $('#view');
  clear(view);
  ctx.setTopbar([]);
  view.scrollTop = 0;
  const mod = VIEWS[name];
  try {
    const unmount = await mod.mount(view, { ...ctx, arg });
    if (typeof unmount === 'function') currentUnmount = unmount;
  } catch (e) {
    view.appendChild(el('div', { class: 'errbox', role: 'alert', text: 'تعذّر عرض هذه الصفحة: ' + e.message }));
  }
  renderConversations();
}

/* ───────── التشغيل ───────── */
async function boot() {
  initTheme();
  $('#newChat').addEventListener('click', () => { ctx.state.convId = null; location.hash = '#/chat'; setTimeout(() => $('#composerInput')?.focus(), 50); });
  $('#menuBtn').addEventListener('click', () => setMenu(!$('#sidebar').classList.contains('open')));
  $('#scrim').addEventListener('click', () => setMenu(false));
  $('#convSearch').addEventListener('input', renderConversations);
  window.addEventListener('hashchange', render);
  window.addEventListener('keydown', e => { if (e.key === 'Escape') setMenu(false); });

  try {
    const h = await api('/api/health');
    $('#verText').textContent = 'الإصدار ' + h.version;
  } catch { $('#verText').textContent = 'الخادم غير متاح'; }

  await Promise.all([loadConversations(), loadThreatBadge()]);
  setInterval(loadThreatBadge, 60_000);
  // تغيير الهاش يطلق حدث hashchange الذي يتولى العرض، وإلا نعرض مباشرة
  if (!location.hash) location.hash = '#/chat';
  else await render();
}

boot().catch(e => {
  document.body.appendChild(el('div', { class: 'errbox', role: 'alert', style: { margin: '20px' }, text: 'تعذّر تشغيل خبت: ' + e.message }));
});

