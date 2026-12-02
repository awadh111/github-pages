/* شاشة الإعدادات: النموذج الافتراضي، التعليمات العامة، الأدوات، المجلدات، المزوّدون، الربط بالجوال، مجلدات الفحص. */
import { api } from '../api.js';
import { el, icon, clear, toast, confirmModal } from '../dom.js';

const PROVIDERS = [
  { id: 'openai', title: 'OpenAI', hint: 'مفتاح من platform.openai.com' },
  { id: 'anthropic', title: 'Anthropic (Claude)', hint: 'مفتاح من console.anthropic.com' },
  { id: 'gemini', title: 'Google Gemini', hint: 'مفتاح من aistudio.google.com' },
  { id: 'custom', title: 'مزوّد متوافق مع OpenAI', hint: 'أي خدمة تعطي عنوان /chat/completions' }
];

const TOOL_GROUPS = [
  { id: 'web', title: 'البحث في الإنترنت', desc: 'بحث وقراءة صفحات' },
  { id: 'apps', title: 'فتح التطبيقات', desc: 'تشغيل تطبيقات مثبّتة على جهازك' },
  { id: 'browser', title: 'فتح الروابط', desc: 'فتح رابط في المتصفح' },
  { id: 'files', title: 'قراءة الملفات', desc: 'داخل المجلدات التي تختارها فقط' },
  { id: 'clipboard', title: 'الحافظة', desc: 'نسخ نص للحافظة' },
  { id: 'system', title: 'معلومات الجهاز', desc: 'نظام التشغيل والذاكرة' }
];

export async function mount(view) {
  const root = el('div', { class: 'page' });
  view.appendChild(root);
  root.appendChild(el('div', { class: 'page-head' }, el('h2', { text: 'الإعدادات' }), el('p', { text: 'تُحفظ على جهازك فقط. المفاتيح لا تظهر بعد حفظها.' })));

  let s = await api('/api/settings');
  let ollamaUrlEl = null;
  let models = { local: { models: [] }, cloud: [] };
  try { models = await api('/api/models'); } catch { /* */ }

  const save = async (patch, msg = 'تم الحفظ') => {
    try {
      const r = await api('/api/settings', { method: 'POST', body: patch });
      s = r.settings;
      toast(r.restartRequired ? 'تم الحفظ — أعد تشغيل خبت ليطبّق تغيير الربط بالجوال' : msg);
      return r;
    } catch (e) { toast(e.message, 'error'); throw e; }
  };

  /* ───── عام ───── */
  const modelOpts = [...models.local.models.map(m => m.name), ...models.cloud.map(m => m.id)];
  const defaultSel = el('select', { 'aria-label': 'النموذج الافتراضي' }, el('option', { value: '' }, '— الأول المتاح —'), modelOpts.map(id => el('option', { value: id, text: id })));
  defaultSel.value = s.defaultModel || '';
  const sys = el('textarea', { rows: 5, 'aria-label': 'تعليمات النظام', maxlength: 20000 });
  sys.value = s.systemPrompt || '';
  const temp = el('input', { type: 'range', min: 0, max: 2, step: 0.1, 'aria-label': 'درجة الإبداع', value: s.temperature });
  const tempOut = el('b', { text: Number(s.temperature).toFixed(1) });
  temp.addEventListener('input', () => { tempOut.textContent = Number(temp.value).toFixed(1); });
  root.appendChild(card('عام', 'النموذج والتعليمات وطريقة الإجابة',
    el('div', { class: 'stack' },
      el('label', { class: 'field' }, 'النموذج الافتراضي', defaultSel),
      el('label', { class: 'field' }, 'تعليمات النظام (شخصية خبت)', sys),
      el('label', { class: 'field' }, el('span', {}, 'درجة الإبداع — ', tempOut, el('span', { class: 'muted', text: '  (0 = دقيق، 2 = مبدع)' })), temp)),
    el('button', {
      class: 'btn primary', type: 'button', onclick: () => save({ defaultModel: defaultSel.value, systemPrompt: sys.value, temperature: Number(temp.value) })
    }, icon('check'), 'حفظ')));

  /* ───── الأدوات ───── */
  const toolToggles = {};
  const toolRows = TOOL_GROUPS.map(g => {
    const cb = el('input', { type: 'checkbox', checked: !!s.links[g.id] });
    toolToggles[g.id] = cb;
    return el('label', { class: 'check' }, cb, el('div', {}, el('b', { text: g.title }), el('small', { text: g.desc })));
  });
  const toolsOn = el('input', { type: 'checkbox', checked: !!s.toolsEnabled });
  const folderInput = el('input', { type: 'text', dir: 'ltr', placeholder: 'مسار مجلد مطلق مثل /home/user/Documents', 'aria-label': 'إضافة مجلد مسموح' });
  const folderList = el('div', { class: 'list' });
  const renderFolders = () => {
    clear(folderList);
    if (!s.links.folders.length) folderList.appendChild(el('div', { class: 'empty small', text: 'لا توجد مجلدات مسموحة. أضف مجلداً ليستطيع النموذج قراءة ملفاته فقط.' }));
    for (const f of s.links.folders) folderList.appendChild(el('div', { class: 'list-item' },
      el('div', { class: 'grow path', text: f }),
      el('button', { class: 'btn small ghost', type: 'button', 'aria-label': 'إزالة ' + f, onclick: () => save({ links: { folders: s.links.folders.filter(x => x !== f) } }).then(renderFolders) }, icon('close'))));
  };
  renderFolders();
  root.appendChild(card('الأدوات الذكية', 'ما يستطيع النموذج فعله على جهازك، وكل مجموعة يمكن إيقافها',
    el('div', { class: 'stack' },
      el('label', { class: 'check' }, toolsOn, el('div', {}, el('b', { text: 'تفعيل الأدوات الذكية' }), el('small', { text: 'إيقافها يجعل النموذج يجيب من معرفته فقط' }))),
      el('div', { class: 'grid-2' }, toolRows),
      el('div', { class: 'field' }, el('span', { text: 'المجلدات المسموح للنموذج بقراءة ملفاتها' }), el('div', { class: 'row' }, el('div', { class: 'grow' }, folderInput), el('button', {
        class: 'btn', type: 'button', onclick: async () => {
          if (!folderInput.value.trim()) return;
          await save({ links: { folders: [...s.links.folders, folderInput.value.trim()] } });
          folderInput.value = '';
          renderFolders();
        }
      }, icon('plus'), 'إضافة')), folderList)),
    el('button', {
      class: 'btn primary', type: 'button', onclick: () => {
        const links = Object.fromEntries(Object.entries(toolToggles).map(([k, cb]) => [k, cb.checked]));
        save({ toolsEnabled: toolsOn.checked, links: { ...links, folders: s.links.folders } });
      }
    }, icon('check'), 'حفظ الأدوات')));

  /* ───── المزوّدون ───── */
  const provInputs = {};
  const provCards = PROVIDERS.map(p => {
    const cur = s.providers[p.id];
    const keyInput = el('input', { type: 'password', autocomplete: 'off', dir: 'ltr', placeholder: cur.hasKey ? '•••••••• (محفوظ — اتركه فارغاً للإبقاء)' : 'الصق المفتاح هنا', 'aria-label': 'مفتاح ' + p.title });
    const url = el('input', { type: 'url', dir: 'ltr', value: cur.baseUrl || '', 'aria-label': 'عنوان ' + p.title });
    const models = el('input', { type: 'text', dir: 'ltr', value: cur.models || '', placeholder: 'أسماء النماذج مفصولة بفواصل (اختياري)', 'aria-label': 'نماذج ' + p.title });
    const label = p.id === 'custom' ? el('input', { type: 'text', value: cur.label || '', placeholder: 'اسم المزوّد', 'aria-label': 'اسم المزوّد' }) : null;
    provInputs[p.id] = { keyInput, url, models, label };
    return el('div', { class: 'card', style: { boxShadow: 'none' } },
      el('div', { class: 'row' }, el('h3', { text: p.title, style: { margin: 0 } }), el('span', { class: 'grow' }), cur.hasKey ? el('span', { class: 'pill ok', text: 'مفتاح محفوظ' }) : el('span', { class: 'pill', text: 'بدون مفتاح' })),
      el('p', { class: 'sub', text: p.hint }),
      el('div', { class: 'stack' },
        label ? el('label', { class: 'field' }, 'اسم المزوّد', label) : null,
        el('label', { class: 'field' }, 'المفتاح (API key)', keyInput),
        el('label', { class: 'field' }, 'العنوان', url),
        el('label', { class: 'field' }, 'أسماء النماذج', models)),
      cur.hasKey ? el('div', { class: 'row', style: { marginTop: '8px' } }, el('button', {
        class: 'btn small ghost danger', type: 'button', onclick: async () => {
          if (!await confirmModal({ title: 'حذف المفتاح؟', body: 'سيتوقف استخدام ' + p.title + ' حتى تضيف مفتاحاً جديداً.', confirmText: 'حذف', danger: true })) return;
          await save({ providers: { [p.id]: { clearKey: true } } }).then(() => location.reload()).catch(() => {});
        }
      }, 'حذف المفتاح')) : null);
  });
  root.appendChild(card('المزوّدون السحابيون', 'اختياري — خبت يعمل محلياً بدونهم',
    el('div', { class: 'stack' },
      el('label', { class: 'field' }, 'عنوان Ollama المحلي', (ollamaUrlEl = el('input', { type: 'url', dir: 'ltr', value: s.ollamaUrl }))),
      el('div', { class: 'grid-2' }, provCards)),
    el('button', {
      class: 'btn primary', type: 'button', onclick: () => {
        const providers = {};
        for (const p of PROVIDERS) {
          const i = provInputs[p.id];
          providers[p.id] = { baseUrl: i.url.value.trim(), models: i.models.value.trim() };
          if (i.keyInput.value.trim()) providers[p.id].apiKey = i.keyInput.value.trim();
          if (i.label) providers[p.id].label = i.label.value.trim();
        }
        save({ ollamaUrl: ollamaUrlEl.value.trim(), providers }).then(() => location.reload()).catch(() => {});
      }
    }, icon('check'), 'حفظ المزوّدين')));

  /* ───── الحماية ───── */
  const scanInput = el('input', { type: 'text', dir: 'ltr', placeholder: 'مجلد إضافي يُفحص مع الفحص الكامل', 'aria-label': 'مجلد فحص إضافي' });
  const scanList = el('div', { class: 'list' });
  const renderScanFolders = () => {
    clear(scanList);
    if (!s.security.scanFolders.length) scanList.appendChild(el('div', { class: 'empty small', text: 'لا توجد مجلدات إضافية.' }));
    for (const f of s.security.scanFolders) scanList.appendChild(el('div', { class: 'list-item' },
      el('div', { class: 'grow path', text: f }),
      el('button', { class: 'btn small ghost', type: 'button', 'aria-label': 'إزالة ' + f, onclick: () => save({ security: { scanFolders: s.security.scanFolders.filter(x => x !== f) } }).then(renderScanFolders) }, icon('close'))));
  };
  renderScanFolders();
  root.appendChild(card('الحماية', 'مجلدات يُضاف فحصها للفحص الكامل',
    el('div', { class: 'stack' },
      el('div', { class: 'row' }, el('div', { class: 'grow' }, scanInput), el('button', {
        class: 'btn', type: 'button', onclick: async () => {
          if (!scanInput.value.trim()) return;
          await save({ security: { scanFolders: [...s.security.scanFolders, scanInput.value.trim()] } });
          scanInput.value = '';
          renderScanFolders();
        }
      }, icon('plus'), 'إضافة')),
      scanList)));

  /* ───── الربط بالجوال ───── */
  const lanOn = el('input', { type: 'checkbox', checked: !!s.lan.enabled });
  root.appendChild(card('الربط بالجوال', 'استخدم خبت من الجوال على الشبكة نفسها',
    el('div', { class: 'stack' },
      el('label', { class: 'check' }, lanOn, el('div', {}, el('b', { text: 'السماح بالربط من الأجهزة على الشبكة' }), el('small', { text: 'بعد التفعيل أعد تشغيل خبت. الجوال يحتاج الرمز أدناه.' }))),
      s.lan.code ? el('p', { class: 'small' }, 'رمز الربط: ', el('b', { class: 'mono', text: s.lan.code })) : null),
    el('button', { class: 'btn primary', type: 'button', onclick: () => save({ lan: { enabled: lanOn.checked } }).catch(() => {}) }, icon('wifi'), 'حفظ')));

  return () => {};
}

function card(title, sub, body, footer) {
  return el('div', { class: 'card' },
    el('h3', { text: title }), el('p', { class: 'sub', text: sub }),
    body,
    footer ? el('div', { class: 'row', style: { marginTop: '16px' } }, footer) : null);
}
