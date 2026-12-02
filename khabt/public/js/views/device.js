/* شاشة الجهاز: التطبيقات المثبتة مع البحث وفتحها، ومعلومات الجهاز، والأدوات المفعّلة للنموذج. */
import { api } from '../api.js';
import { el, icon, clear, toast } from '../dom.js';

const MAX = 300;
const norm = s => String(s || '').toLowerCase().replace(/[ً-ْـ]/g, '').replace(/[إأآ]/g, 'ا').replace(/ة/g, 'ه').replace(/ى/g, 'ي');

const GROUP_LABEL = { core: 'أساسية', web: 'الإنترنت', apps: 'التطبيقات', browser: 'المتصفح', files: 'الملفات', clipboard: 'الحافظة', system: 'معلومات الجهاز' };

export async function mount(view) {
  const root = el('div', { class: 'page' });
  view.appendChild(root);
  root.appendChild(el('div', { class: 'page-head' },
    el('h2', { text: 'الجهاز والتطبيقات' }),
    el('p', { text: 'شغّل أي تطبيق مثبّت بالاسم. يُشغَّل فقط ما اكتشفه خبت على جهازك.' })));

  const appsCard = el('div', { class: 'card' });
  const search = el('input', { type: 'search', placeholder: 'ابحث عن تطبيق…', 'aria-label': 'بحث في التطبيقات', autocomplete: 'off' });
  const grid = el('div', { class: 'service-grid', style: { gridTemplateColumns: 'repeat(auto-fill, minmax(160px, 1fr))' } });
  const count = el('span', { class: 'small muted' });
  appsCard.append(el('h3', { text: 'التطبيقات المثبّتة' }), el('div', { class: 'row', style: { margin: '8px 0 12px' } }, el('div', { class: 'grow' }, search), count), grid);
  root.appendChild(appsCard);

  let apps = [];
  try {
    apps = (await api('/api/device/apps')).apps;
  } catch (e) {
    grid.appendChild(el('div', { class: 'errbox', role: 'alert', text: e.message }));
  }

  function render() {
    const q = norm(search.value.trim());
    const list = apps.filter(a => !q || norm(a.name).includes(q));
    count.textContent = `${list.length} من ${apps.length}`;
    clear(grid);
    if (!list.length) { grid.appendChild(el('div', { class: 'empty', text: apps.length ? 'لا نتائج' : 'لم يُعثر على تطبيقات — تأكد من صلاحيات الوصول.' })); return; }
    for (const a of list.slice(0, MAX)) {
      grid.appendChild(el('button', {
        class: 'service-card', type: 'button', title: 'فتح ' + a.name,
        onclick: async () => {
          try { await api('/api/device/open', { method: 'POST', body: { id: a.id } }); toast('تم فتح ' + a.name); }
          catch (e) { toast(e.message, 'error'); }
        }
      }, el('span', { class: 'dot', style: { background: 'var(--accent)' } }, icon('device')), el('b', { text: a.name }), el('small', { text: a.kind === 'store' ? 'تطبيق من المتجر' : a.kind === 'system' ? 'تطبيق النظام' : 'تطبيق مثبّت' })));
    }
    if (list.length > MAX) grid.parentNode.appendChild(el('p', { class: 'small muted', text: `يُعرض أول ${MAX} — ضيّق البحث لرؤية المزيد.` }));
  }
  search.addEventListener('input', render);
  render();

  const info = el('div', { class: 'card' }, el('h3', { text: 'معلومات الجهاز' }), el('div', { class: 'muted small', text: 'جارٍ التحميل…' }));
  const tools = el('div', { class: 'card' }, el('h3', { text: 'ما يستطيع خبت فعله للنموذج' }), el('div', { class: 'muted small', text: 'جارٍ التحميل…' }));
  root.appendChild(el('div', { class: 'grid-2' }, info, tools));

  try {
    const i = await api('/api/device/info');
    clear(info).append(el('h3', { text: 'معلومات الجهاز' }), el('dl', { class: 'kv' },
      el('dt', { text: 'النظام' }), el('dd', { text: i.os }),
      el('dt', { text: 'المعالج' }), el('dd', { text: `${i.cpu || '—'} (${i.cores} نواة)` }),
      el('dt', { text: 'الذاكرة' }), el('dd', { text: `${i.ram_free_gb} غ.ب متاحة من ${i.ram_total_gb} غ.ب` }),
      el('dt', { text: 'مدة التشغيل' }), el('dd', { text: `${i.uptime_hours} ساعة` }),
      el('dt', { text: 'اسم الجهاز' }), el('dd', { text: i.hostname })));
  } catch (e) { clear(info).append(el('h3', { text: 'معلومات الجهاز' }), el('div', { class: 'errbox', text: e.message })); }

  try {
    const { active } = await api('/api/tools');
    const groups = [...new Set(active.map(t => t.group))];
    clear(tools).append(el('h3', { text: 'ما يستطيع خبت فعله للنموذج' }),
      el('p', { class: 'sub', text: 'هذه الأدوات مفعّلة الآن. تغيير ذلك من الإعدادات → الأدوات.' }),
      groups.length ? el('div', { class: 'row', style: { gap: '6px' } }, groups.map(g => el('span', { class: 'pill info', text: GROUP_LABEL[g] || g }))) : el('div', { class: 'empty', text: 'كل الأدوات معطّلة.' }),
      el('div', { class: 'small muted', style: { marginTop: '12px' }, text: `${active.length} أداة مفعّلة: ${active.map(t => t.name).join('، ')}` }));
  } catch (e) { clear(tools).append(el('h3', { text: 'ما يستطيع خبت فعله للنموذج' }), el('div', { class: 'errbox', text: e.message })); }

  return () => {};
}
