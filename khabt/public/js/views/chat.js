/* شاشة المحادثة: الرسائل، البث المباشر، أدوات النموذج، المرفقات، الخدمات الذكية، إعادة التوليد. */
import { api, ndjson } from '../api.js';
import { el, $, icon, clear, toast, fmtBytes } from '../dom.js';
import { renderMarkdown } from '../markdown.js';

const MODEL_KEY = 'khabt-model';
const MAX_IMAGES = 6;
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;

const newId = () => {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let s = '';
  const a = new Uint8Array(12);
  crypto.getRandomValues(a);
  for (const b of a) s += alphabet[b % alphabet.length];
  return s;
};

const readAsDataUrl = file => new Promise((resolve, reject) => {
  const fr = new FileReader();
  fr.onload = () => resolve(fr.result);
  fr.onerror = () => reject(fr.error);
  fr.readAsDataURL(file);
});

/** عنصر رسالة واحدة. يُعاد تحديثه أثناء البث. */
function messageNode(m, handlers) {
  const isUser = m.role === 'user';
  const avatar = el('div', { class: 'avatar', 'aria-hidden': 'true' }, isUser ? null : icon('bolt'));
  const bubble = el('div', { class: 'bubble' });
  const wrap = el('div', { class: 'msg-wrap' },
    el('div', { class: 'msg ' + (isUser ? 'user' : 'assistant') }, isUser ? null : avatar, el('div', { class: 'grow', style: { minWidth: 0 } }, bubble)));
  const node = { wrap, bubble, avatar, m, handlers };
  renderBubble(node, handlers);
  return node;
}

function renderBubble(node, handlers = node.handlers || {}) {
  const { bubble, m } = node;
  clear(bubble);
  if (m.role === 'user') {
    if (m.images?.length) {
      bubble.appendChild(el('div', { class: 'attachments' }, m.images.map(src => el('img', { src, alt: 'مرفق', loading: 'lazy' }))));
    }
    if (m.content) bubble.appendChild(el('div', { dir: 'auto', style: { whiteSpace: 'pre-wrap' }, text: m.content }));
    return;
  }
  if (m.thinking) {
    bubble.appendChild(el('details', { class: 'think' }, el('summary', { text: 'التفكير' }), el('div', { style: { whiteSpace: 'pre-wrap', marginTop: '6px' }, text: m.thinking })));
  }
  for (const t of m.tools || []) {
    bubble.appendChild(el('span', { class: 'tool-chip ' + t.status, title: t.detail || '' }, el('span', { 'aria-hidden': 'true', text: t.icon }), el('span', { text: t.label })));
  }
  for (const n of m.notes || []) bubble.appendChild(el('div', { class: 'note', style: { marginBottom: '8px' }, text: n }));
  if (m.pending && !m.content) {
    bubble.appendChild(el('div', { class: 'typing', 'aria-label': m.status || 'جارٍ الكتابة' }, el('i'), el('i'), el('i')));
  }
  if (m.streaming) {
    bubble.appendChild(el('div', { dir: 'auto', style: { whiteSpace: 'pre-wrap' }, text: m.content }));
  } else if (m.content) {
    bubble.appendChild(renderMarkdown(m.content));
  }
  if (m.error) bubble.appendChild(el('div', { class: 'errbox', role: 'alert', text: m.error }));
  if (!m.pending && m.content) {
    const meta = el('div', { class: 'msg-meta' });
    if (m.stats) meta.appendChild(el('span', { text: `${m.stats}` }));
    meta.appendChild(el('button', { class: 'btn ghost small', type: 'button', onclick: () => handlers.copy?.(m.content) }, icon('copy'), 'نسخ'));
    if (handlers.canRegenerate) meta.appendChild(el('button', { class: 'btn ghost small', type: 'button', onclick: handlers.regenerate }, icon('refresh'), 'إعادة'));
    bubble.appendChild(meta);
  }
}

export async function mount(view, ctx) {
  const chatEl = el('section', { class: 'chat', 'aria-label': 'المحادثة' });
  const scroller = el('div', { class: 'messages', role: 'log', 'aria-live': 'polite' });
  const serviceRow = el('div', { class: 'chip-row', role: 'group', 'aria-label': 'الخدمة الذكية' });
  const attachRow = el('div', { class: 'attachments', hidden: true });
  const input = el('textarea', { id: 'composerInput', rows: 1, placeholder: 'اكتب رسالتك…', title: 'Enter للإرسال، Shift+Enter لسطر جديد', 'aria-label': 'اكتب رسالتك' });
  const fileInput = el('input', { type: 'file', accept: 'image/*', multiple: true, hidden: true, 'aria-hidden': 'true' });
  const attachBtn = el('button', { class: 'btn ghost icon', type: 'button', title: 'إرفاق صورة', 'aria-label': 'إرفاق صورة' }, icon('image'));
  const sendBtn = el('button', { class: 'btn primary send', type: 'button', title: 'إرسال', 'aria-label': 'إرسال' }, icon('send'));
  const stopBtn = el('button', { class: 'btn send', type: 'button', title: 'إيقاف', 'aria-label': 'إيقاف الرد', hidden: true }, icon('stop'));
  const modelSelect = el('select', { class: 'model-select', 'aria-label': 'النموذج' });
  const composer = el('div', { class: 'composer-wrap' },
    serviceRow, attachRow,
    el('div', { class: 'composer' }, input, el('div', { class: 'composer-bar' }, attachBtn, fileInput, el('span', { class: 'grow' }), stopBtn, sendBtn)));
  chatEl.append(scroller, composer);
  view.appendChild(chatEl);

  let convo = [];       // الرسائل بصيغة الخادم (user/assistant)
  let nodes = [];         // عناصر DOM لكل رسالة
  let attachments = [];   // صور بانتظار الإرسال
  let services = [];
  let serviceId = '';
  let controller = null;
  let convTitle = '';
  let convCreatedId = ctx.arg || '';
  let models = { local: { reachable: false, models: [] }, cloud: [] };
  let unmounted = false;

  // الإعداد: قائمة النماذج في الشريط العلوي
  ctx.setTopbar([modelSelect, el('span', { class: 'grow' }), el('span', { class: 'small muted', id: 'chatStatus' })]);

  async function loadModels() {
    try { models = await api('/api/models'); } catch { /* */ }
    const saved = (() => { try { return localStorage.getItem(MODEL_KEY) || ''; } catch { return ''; } })();
    clear(modelSelect);
    const all = [
      ...models.local.models.map(m => ({ id: m.name, label: m.name + (m.params ? ` · ${m.params}` : '') })),
      ...models.cloud.map(m => ({ id: m.id, label: `${m.name} (${m.label})` }))
    ];
    if (!all.length) {
      modelSelect.appendChild(el('option', { value: '' }, models.local.reachable ? 'لا توجد نماذج — نزّل واحداً من النماذج' : 'Ollama غير متصل'));
      modelSelect.disabled = true;
      return;
    }
    modelSelect.disabled = false;
    for (const m of all) modelSelect.appendChild(el('option', { value: m.id, text: m.label }));
    const pick = [saved, (await api('/api/settings')).defaultModel, all[0].id].find(v => v && all.some(m => m.id === v));
    modelSelect.value = pick || all[0].id;
  }
  modelSelect.addEventListener('change', () => { try { localStorage.setItem(MODEL_KEY, modelSelect.value); } catch { /* */ } });

  async function loadServices() {
    try { services = await api('/api/services'); } catch { services = []; }
    renderServiceChips();
  }

  function renderServiceChips() {
    clear(serviceRow);
    const mk = (id, name) => el('button', {
      class: 'btn', type: 'button', 'aria-pressed': String(serviceId === id),
      onclick: () => { serviceId = serviceId === id ? '' : id; renderServiceChips(); }
    }, name);
    serviceRow.appendChild(mk('', 'محادثة عامة'));
    for (const s of services) serviceRow.appendChild(mk(s.id, s.name));
  }

  function renderWelcome() {
    scroller.appendChild(el('div', { class: 'welcome' },
      el('div', { class: 'avatar', style: { margin: '0 auto', width: '56px', height: '56px' } }, el('img', { src: '/icon.png', alt: '', width: 56, height: 56 })),
      el('h1', { text: 'بماذا أساعدك اليوم؟' }),
      el('p', { text: 'محادثة محلية على جهازك، مع أدوات تبحث وتفتح التطبيقات وتحسب. اختر خدمة أو اكتب مباشرة.' }),
      el('div', { class: 'service-grid' }, services.map(s => el('button', {
        class: 'service-card', type: 'button',
        onclick: () => { serviceId = s.id; renderServiceChips(); input.value = s.starter || ''; autosize(); input.focus(); }
      }, el('span', { class: 'dot', style: { background: s.color } }, icon('bolt')), el('b', { text: s.name }), el('small', { text: s.desc })))))
    );
  }

  function renderAll() {
    clear(scroller);
    nodes = [];
    if (!convo.length) { renderWelcome(); return; }
    convo.forEach((m, idx) => {
      const isLastAssistant = m.role === 'assistant' && idx === convo.length - 1;
      const n = messageNode(m, {
        copy: t => navigator.clipboard?.writeText(t).then(() => toast('تم النسخ')).catch(() => {}),
        canRegenerate: isLastAssistant && !controller,
        regenerate: () => regenerate()
      });
      nodes.push(n);
      scroller.appendChild(n.wrap);
    });
    scroller.scrollTop = scroller.scrollHeight;
  }

  function autosize() {
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 200) + 'px';
  }
  input.addEventListener('input', autosize);
  input.addEventListener('keydown', e => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); }
  });

  attachBtn.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', async () => {
    for (const f of [...fileInput.files]) {
      if (attachments.length >= MAX_IMAGES) { toast(`الحد الأقصى ${MAX_IMAGES} صور`, 'error'); break; }
      if (!f.type.startsWith('image/')) continue;
      if (f.size > MAX_IMAGE_BYTES) { toast(`الصورة ${f.name} أكبر من ${fmtBytes(MAX_IMAGE_BYTES)}`, 'error'); continue; }
      attachments.push(await readAsDataUrl(f));
    }
    fileInput.value = '';
    renderAttachments();
  });

  function renderAttachments() {
    clear(attachRow);
    attachRow.hidden = !attachments.length;
    attachments.forEach((src, i) => attachRow.appendChild(el('div', { class: 'attach-x' },
      el('img', { src, alt: 'صورة مرفقة ' + (i + 1) }),
      el('button', { type: 'button', 'aria-label': 'إزالة الصورة', onclick: () => { attachments.splice(i, 1); renderAttachments(); } }, '×'))));
  }

  stopBtn.addEventListener('click', () => controller?.abort());
  sendBtn.addEventListener('click', () => send());

  function setBusy(busy) {
    sendBtn.hidden = busy;
    stopBtn.hidden = !busy;
    input.disabled = false;
    attachBtn.disabled = busy;
    modelSelect.disabled = busy;
    const st = document.getElementById('chatStatus');
    if (st) st.textContent = busy ? 'يكتب…' : '';
  }

  /** يحفظ المحادثة على الخادم (نص وصور)، وينشئ عنواناً من أول رسالة */
  async function persist() {
    if (!convo.length) return;
    if (!convCreatedId) convCreatedId = newId();
    if (!convTitle) {
      const first = convo.find(m => m.role === 'user');
      convTitle = (first?.content || 'محادثة جديدة').replace(/\s+/g, ' ').slice(0, 60) || 'محادثة جديدة';
    }
    ctx.state.convId = convCreatedId;
    if (location.hash !== '#/chat/' + convCreatedId) history.replaceState(null, '', '#/chat/' + convCreatedId);
    const messages = convo.map(m => ({ role: m.role, content: m.content, ...(m.images?.length ? { images: m.images } : {}) }));
    await api('/api/conversations/' + convCreatedId, { method: 'PUT', body: { title: convTitle, model: modelSelect.value, messages } });
    ctx.refreshConversations();
  }

  async function runTurn(userMsg) {
    const assistant = { role: 'assistant', content: '', thinking: '', tools: [], notes: [], pending: true, streaming: true, status: '' };
    convo.push(assistant);
    const idx = convo.length - 1;
    renderAll();
    const node = nodes[idx];
    let rafPending = false;
    const repaint = () => {
      if (rafPending) return;
      rafPending = true;
      requestAnimationFrame(() => {
        rafPending = false;
        if (unmounted) return;
        // تحديث موضعي للنص أثناء البث بدل إعادة بناء الشجرة كاملة
        renderBubble(node);
        scroller.scrollTop = scroller.scrollHeight;
      });
    };
    controller = new AbortController();
    setBusy(true);
    const started = Date.now();
    const toolsById = new Map();
    const body = {
      model: modelSelect.value, service: serviceId || undefined,
      messages: convo.slice(0, -1).map(m => ({ role: m.role, content: m.content, ...(m.images?.length ? { images: m.images } : {}) }))
    };
    try {
      await ndjson('/api/chat', body, ev => {
        switch (ev.t) {
          case 'delta': assistant.content += ev.c; assistant.status = 'generating'; repaint(); break;
          case 'think': assistant.thinking += ev.c; repaint(); break;
          case 'status': assistant.status = ev.c; repaint(); break;
          case 'note': assistant.notes.push(ev.c); repaint(); break;
          case 'tool': {
            if (ev.status === 'run') { const t = { id: ev.id, icon: ev.icon, label: ev.label, status: 'run' }; assistant.tools.push(t); toolsById.set(ev.id, t); }
            else { const t = toolsById.get(ev.id); if (t) { t.status = ev.status === 'error' ? 'error' : 'done'; if (ev.detail) t.detail = ev.detail; } }
            repaint(); break;
          }
          case 'sep': assistant.content += assistant.content && !assistant.content.endsWith('\n') ? '\n\n' : ''; repaint(); break;
          case 'stats': assistant.stats = `${ev.s.tokens || 0} رمز` + (ev.s.ms ? ` · ${(ev.s.ms / 1000).toFixed(1)} ث` : ''); repaint(); break;
          case 'error': assistant.error = ev.error; break;
          case 'done': assistant.stats = assistant.stats || `${((ev.ms ?? Date.now() - started) / 1000).toFixed(1)} ث`; break;
        }
      }, controller.signal);
    } catch (e) {
      if (e.name !== 'AbortError') assistant.error = e.message;
    }
    assistant.pending = false;
    assistant.streaming = false;
    assistant.status = '';
    for (const t of assistant.tools) if (t.status === 'run') t.status = 'done';
    controller = null;
    setBusy(false);
    renderAll();
    try { await persist(); } catch (e) { toast('تعذّر حفظ المحادثة: ' + e.message, 'error'); }
    return userMsg;
  }

  async function send() {
    if (controller) return;
    const text = input.value.trim();
    if (!text && !attachments.length) return;
    if (!modelSelect.value) { toast('اختر نموذجاً أولاً', 'error'); return; }
    const msg = { role: 'user', content: text, ...(attachments.length ? { images: attachments.slice() } : {}) };
    attachments = [];
    renderAttachments();
    input.value = '';
    autosize();
    convo.push(msg);
    await runTurn(msg);
    input.focus();
  }

  async function regenerate() {
    if (controller) return;
    // نحذف آخر رد ونعيد توليده من نفس الرسالة
    if (convo.at(-1)?.role !== 'assistant') return;
    convo.pop();
    const last = convo.at(-1);
    if (!last || last.role !== 'user') return;
    await runTurn(last);
  }

  // تحميل محادثة موجودة
  if (ctx.arg) {
    try {
      const c = await api('/api/conversations/' + encodeURIComponent(ctx.arg));
      convTitle = c.title;
      convCreatedId = c.id;
      convo = (c.messages || []).map(m => ({ role: m.role, content: m.content, ...(m.images?.length ? { images: m.images } : {}) }));
      ctx.state.convId = c.id;
      if (c.model) { try { localStorage.setItem(MODEL_KEY, c.model); } catch { /* */ } }
    } catch {
      toast('المحادثة غير موجودة', 'error');
      convo = [];
      convCreatedId = '';
    }
  } else {
    ctx.state.convId = null;
  }

  await Promise.all([loadModels(), loadServices()]);
  renderAll();
  setBusy(false);
  input.focus();

  return () => {
    unmounted = true;
    controller?.abort();
    ctx.setTopbar([]);
  };
}
