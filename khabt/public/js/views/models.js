/* شاشة النماذج: النماذج المحلية في Ollama (عرض، تنزيل بتقدم، حذف)، وقوائم النماذج السحابية المفعّلة. */
import { api, ndjson } from '../api.js';
import { el, icon, clear, toast, confirmModal, fmtBytes } from '../dom.js';

const SUGGESTED = [
  { name: 'qwen2.5:3b', note: 'خفيف ويفهم العربية بشكل جيد، مناسب للأجهزة الصغيرة' },
  { name: 'qwen2.5:7b', note: 'توازن جيد بين السرعة والجودة، يدعم الأدوات' },
  { name: 'gemma3:4b', note: 'نموذج متوسط الحجم من Google' }
];

export async function mount(view, ctx) {
  const root = el('div', { class: 'page' });
  view.appendChild(root);
  root.appendChild(el('div', { class: 'page-head' },
    el('h2', { text: 'النماذج' }),
    el('p', { text: 'النماذج المحلية تعمل على جهازك دون إنترنت. النماذج السحابية تحتاج مفتاح API تضيفه من الإعدادات.' })));

  const statusSlot = el('div');
  const localSlot = el('div');
  const pullSlot = el('div');
  const cloudSlot = el('div');
  root.append(statusSlot, localSlot, pullSlot, cloudSlot);

  let data = { local: { reachable: false, models: [] }, cloud: [] };
  let controller = null;

  async function load() {
    data = await api('/api/models');
    const h = await api('/api/health');
    const up = h.ollama.reachable;
    clear(statusSlot).appendChild(el('div', { class: 'hero ' + (up ? 'ok' : 'warn'), role: 'status' },
      el('div', { class: 'shield' }, icon('cube')),
      el('div', { class: 'grow' },
        el('h2', { text: up ? 'Ollama يعمل' : 'Ollama غير متصل' }),
        el('p', {}, up ? 'الإصدار ' : 'ثبّت Ollama من ollama.com وشغّله، ثم حدّث هذه الصفحة.', up ? el('span', { dir: 'ltr', class: 'mono', text: h.ollama.version || '—' }) : null, up ? ` · ${data.local.models.length} نموذج محلي` : null))));
    renderLocal();
    renderCloud();
  }

  function renderLocal() {
    const list = data.local.models;
    clear(localSlot).appendChild(el('div', { class: 'card' },
      el('h3', { text: 'النماذج المحلية' }),
      el('p', { class: 'sub', text: 'حذف النموذج يحرر مساحته على القرص.' }),
      list.length
        ? el('div', { class: 'list' }, list.map(m => el('div', { class: 'list-item' },
          el('div', { class: 'grow' },
            el('div', { class: 'name mono', text: m.name }),
            el('div', { class: 'small muted', text: [m.params, m.quant, fmtBytes(m.size)].filter(Boolean).join(' · ') })),
          el('button', { class: 'btn small danger', type: 'button', 'aria-label': 'حذف ' + m.name, onclick: () => remove(m.name) }, icon('trash'), 'حذف'))))
        : el('div', { class: 'empty', text: 'لا توجد نماذج محلية بعد. نزّل واحداً من الأسفل.' })));
  }

  function renderPull() {
    const input = el('input', { type: 'text', dir: 'ltr', placeholder: 'مثال: qwen2.5:3b', 'aria-label': 'اسم النموذج للتنزيل', autocomplete: 'off' });
    const bar = el('div', { class: 'progress', hidden: true, role: 'progressbar' }, el('div'));
    const label = el('div', { class: 'small muted', hidden: true });
    const go = el('button', { class: 'btn primary', type: 'button', onclick: () => pull(input.value.trim(), go, bar, label) }, icon('download'), 'تنزيل');
    const stop = el('button', { class: 'btn danger small', type: 'button', hidden: true, onclick: () => controller?.abort() }, 'إيقاف');
    clear(pullSlot).appendChild(el('div', { class: 'card' },
      el('h3', { text: 'تنزيل نموذج جديد' }),
      el('p', { class: 'sub', text: 'اكتب اسم النموذج كما في مكتبة Ollama.' }),
      el('div', { class: 'row' }, el('div', { class: 'grow' }, input), go, stop),
      bar, label,
      el('div', { class: 'row', style: { marginTop: '12px', gap: '6px' } }, el('span', { class: 'small muted', text: 'اقتراحات:' }), SUGGESTED.map(s => el('button', {
        class: 'btn small', type: 'button', title: s.note, onclick: () => { input.value = s.name; input.focus(); }
      }, s.name)))));
  }

  async function pull(name, go, bar, label) {
    if (!name) { toast('اكتب اسم النموذج أولاً', 'error'); return; }
    controller = new AbortController();
    go.disabled = true;
    bar.hidden = false; label.hidden = false;
    bar.classList.add('indeterminate');
    label.textContent = 'جارٍ الاتصال…';
    try {
      await ndjson('/api/models/pull', { name }, ev => {
        if (ev.t === 'progress') {
          const pct = ev.total ? Math.round((ev.completed / ev.total) * 100) : null;
          bar.classList.toggle('indeterminate', pct === null);
          if (pct !== null) bar.firstChild.style.width = pct + '%';
          label.textContent = `${ev.status}${pct !== null ? ` · ${pct}% · ${fmtBytes(ev.completed)} / ${fmtBytes(ev.total)}` : ''}`;
        } else if (ev.t === 'error') {
          throw new Error(ev.error);
        }
      }, controller.signal);
      toast('تم تنزيل ' + name);
      await load();
    } catch (e) {
      if (e.name !== 'AbortError') toast(e.message, 'error');
      label.textContent = e.name === 'AbortError' ? 'أُوقف التنزيل' : '';
    } finally {
      go.disabled = false;
      bar.hidden = true;
      controller = null;
    }
  }

  async function remove(name) {
    if (!await confirmModal({ title: 'حذف النموذج؟', body: name, confirmText: 'حذف', danger: true })) return;
    try { await api('/api/models/' + encodeURIComponent(name), { method: 'DELETE' }); toast('تم حذف ' + name); await load(); }
    catch (e) { toast(e.message, 'error'); }
  }

  function renderCloud() {
    const rows = data.cloud;
    clear(cloudSlot).appendChild(el('div', { class: 'card' },
      el('h3', { text: 'النماذج السحابية المفعّلة' }),
      el('p', { class: 'sub', text: 'تظهر هنا النماذج لكل مزوّد أضفت مفتاحه في الإعدادات. أسماء النماذج قابلة للتعديل هناك.' }),
      rows.length
        ? el('div', { class: 'list' }, rows.map(m => el('div', { class: 'list-item' }, el('div', { class: 'grow' }, el('div', { class: 'name mono', text: m.name }), el('div', { class: 'small muted', text: m.label })))))
        : el('div', { class: 'empty', text: 'لا توجد نماذج سحابية مفعّلة. أضف مفتاح مزوّد من الإعدادات.' })));
  }

  renderPull();
  await load();
  return () => { controller?.abort(); };
}
