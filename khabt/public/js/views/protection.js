/* شاشة الحماية: حالة الحماية، الفحص، التهديدات، التنظيف، العزل، قائمة الهاشات، وسجل التدقيق.
 * كل حذف أو عزل يمر بمعاينة يعرضها الخادم أولاً، ثم تأكيد من المستخدم. */
import { api } from '../api.js';
import { el, icon, clear, toast, confirmModal, fmtBytes, fmtDate, timeAgo } from '../dom.js';

const SEV_LABEL = { high: 'خطر عالٍ', medium: 'متوسط', low: 'للمراجعة' };
const SEV_CLASS = { high: 'bad', medium: 'warn', low: 'info' };
const MAX_RENDER = 300;

function heroState(s) {
  const threatsOpen = s.threats > 0;
  const realtimeOff = s.realtime.supported && s.realtime.enabled === false;
  const engines = s.engines.defender.available || s.engines.clamav.available;
  if (threatsOpen) return { cls: 'bad', title: `${s.threats} عنصر يحتاج مراجعتك`, sub: 'راجع القائمة أدناه واختر العزل أو الحذف أو التجاهل.' };
  if (realtimeOff) return { cls: 'warn', title: 'الحماية اللحظية مُعطّلة', sub: 'فعّلها من «أمن ويندوز» لتحمي الملفات أثناء استخدامها.' };
  if (!engines) return { cls: 'warn', title: 'لا يوجد محرك فحص حقيقي', sub: 'الكشف الإرشادي يعمل، لكن ثبّت ClamAV على لينكس لحماية أفضل.' };
  if (!s.lastScan) return { cls: 'warn', title: 'لم يُجرَ فحص بعد', sub: 'ابدأ فحصاً سريعاً للتحقق من الجهاز.' };
  return { cls: 'ok', title: 'جهازك محمي', sub: `آخر فحص ${timeAgo(Date.parse(s.lastScan.finishedAt))} — لم يُكتشف شيء يحتاج تدخلاً.` };
}

export async function mount(view, ctx) {
  let status = null;
  let pollTimer = null;
  let stopped = false;
  let selected = new Set();
  const bulkRefs = {};

  const root = el('div', { class: 'page' });
  view.appendChild(root);

  root.appendChild(el('div', { class: 'page-head' },
    el('h2', { text: 'الحماية والتنظيف' }),
    el('p', { text: 'افحص جهازك، راجع ما يُكتشف، ونظّف الملفات المؤقتة. لا يحذف خبت شيئاً دون معاينة وتأكيدك.' })));

  const heroSlot = el('div');
  const statsSlot = el('div', { class: 'grid-3' });
  const scanSlot = el('div');
  const engineSlot = el('div', { class: 'grid-2' });
  const threatSlot = el('div');
  const cleanSlot = el('div');
  const quarSlot = el('div');
  const hashSlot = el('div');
  const auditSlot = el('div');
  root.append(heroSlot, statsSlot, scanSlot, threatSlot, engineSlot, cleanSlot, quarSlot, hashSlot, auditSlot);

  /* ───────── الحالة ───────── */
  async function loadStatus() {
    status = await api('/api/security/status');
    renderHero();
    renderStats();
    renderEngines();
    renderScan();
    ctx.refreshThreatBadge?.();
    if (status.scan && status.scan.status === 'running') schedulePoll(); else clearPoll();
  }

  function renderHero() {
    const h = heroState(status);
    clear(heroSlot).appendChild(el('div', { class: 'hero ' + h.cls, role: 'status' },
      el('div', { class: 'shield' }, icon('shield')),
      el('div', { class: 'grow' }, el('h2', { text: h.title }), el('p', { text: h.sub }))));
  }

  function renderStats() {
    const last = status.lastScan;
    clear(statsSlot).append(
      el('div', { class: 'stat' }, el('b', { text: String(status.threats) }), el('span', { text: 'تهديدات بانتظار المراجعة' })),
      el('div', { class: 'stat' }, el('b', { text: last ? timeAgo(Date.parse(last.finishedAt)) : '—', style: { fontSize: '18px' } }), el('span', { text: last ? `آخر فحص (${kindLabel(last.kind)}) · ${last.scanned} ملف` : 'لم يُجرَ فحص بعد' })),
      el('div', { class: 'stat' }, el('b', { text: String(status.quarantine) }), el('span', { text: 'ملفات في العزل' })));
  }

  const kindLabel = k => ({ quick: 'سريع', full: 'كامل', custom: 'مجلد محدد' }[k] || k);

  function renderEngines() {
    const d = status.engines.defender, c = status.engines.clamav;
    const defenderCard = el('div', { class: 'card' },
      el('h3', { text: 'Microsoft Defender' }),
      el('p', { class: 'sub', text: d.available ? 'محرك ويندوز المدمج — يستخدم تواقيعه الرسمية' : d.reason }),
      d.available ? el('dl', { class: 'kv' },
        el('dt', { text: 'الحالة' }), el('dd', { text: d.enabled ? 'مُفعّل' : 'مُعطّل' }),
        el('dt', { text: 'الحماية اللحظية' }), el('dd', { text: d.realtime ? 'تعمل' : 'مُعطّلة' }),
        el('dt', { text: 'إصدار التواقيع' }), el('dd', { class: 'mono', text: d.signatureVersion || '—' }),
        el('dt', { text: 'آخر تحديث' }), el('dd', { text: fmtDate(d.signatureUpdated) })) : null);
    const clamCard = el('div', { class: 'card' },
      el('h3', { text: 'ClamAV' }),
      el('p', { class: 'sub', text: c.available ? (c.version || 'مثبّت') : c.reason }),
      !c.available ? el('p', { class: 'small muted', text: 'مثبّت على لينكس: sudo apt install clamav clamav-freshclam ثم شغّل freshclam.' }) : null);
    const updateCard = el('div', { class: 'card' },
      el('h3', { text: 'التواقيع والتحديث' }),
      el('p', { class: 'sub', text: 'حدّث التواقيع قبل الفحص لاكتشاف أحدث التهديدات.' }),
      el('button', { class: 'btn primary', type: 'button', onclick: doUpdate }, icon('refresh'), 'تحديث التواقيع'),
      el('p', { class: 'small muted', style: { marginTop: '10px' }, text: 'قائمة الهاشات المشبوهة: ' + status.badHashes + ' بصمة' }));
    clear(engineSlot).append(defenderCard, clamCard, updateCard);
  }

  async function doUpdate() {
    toast('جارٍ تحديث التواقيع…');
    try {
      const r = await api('/api/security/signatures/update', { method: 'POST', body: {} });
      for (const x of r.results) toast(`${x.engine}: ${x.message}`, x.ok ? 'info' : 'error');
      await loadStatus();
    } catch (e) { toast(e.message, 'error'); }
  }

  /* ───────── الفحص ───────── */
  function renderScan() {
    const job = status.scan;
    const running = job && job.status === 'running';
    const pathInput = el('input', { type: 'text', id: 'customPath', placeholder: 'مثال: D:\\ أو /home/user/Projects', dir: 'ltr', 'aria-label': 'مسار المجلد المراد فحصه', disabled: running });
    const btn = (label, kind, ic) => el('button', {
      class: 'btn', type: 'button', disabled: running,
      onclick: () => startScan(kind, kind === 'custom' ? pathInput.value.trim() : '')
    }, icon(ic), label);
    const panel = el('div', { class: 'card', 'aria-live': 'polite' },
      el('h3', { text: 'فحص الجهاز' }),
      el('p', { class: 'sub', text: 'السريع: الملفات المؤقتة والتنزيلات وبدء التشغيل. الكامل: مجلد المستخدم كاملاً إضافة إلى ذلك. ويمكن اختيار مجلد محدد.' }),
      running ? null : el('div', { class: 'row' }, btn('فحص سريع', 'quick', 'shield'), btn('فحص كامل', 'full', 'folder'), el('div', { class: 'row grow' }, pathInput, btn('فحص المجلد', 'custom', 'search')), null),
      running ? progressBlock(job) : null,
      !running && job && job.status !== 'running' ? el('p', { class: 'small muted', style: { marginTop: '10px' }, text: `آخر عملية: ${kindLabel(job.kind)} — ${statusLabel(job.status)}` }) : null);
    clear(scanSlot).appendChild(panel);
    if (job?.errors?.length) {
      scanSlot.appendChild(el('div', { class: 'note', style: { marginTop: '10px' }, text: 'ملاحظات: ' + job.errors.join(' · ') }));
    }
  }

  const statusLabel = s => ({ done: 'اكتمل', cancelled: 'أُلغي', error: 'فشل', running: 'قيد التشغيل' }[s] || s);

  function progressBlock(job) {
    const p = job.progress;
    const phase = p.phase === 'heuristic' ? 'فحص إرشادي للملفات' : p.phase === 'engines' ? 'فحص بالمحركات' : 'تحضير';
    const pct = p.total ? Math.round(((p.index || 0) / p.total) * 100) : null;
    return el('div', { style: { marginTop: '12px' } },
      el('div', { class: 'row' }, el('b', { text: phase }), el('span', { class: 'grow' }), el('span', { class: 'small muted', text: `${p.scanned} ملف · ${p.found} ملاحظة` })),
      el('div', { class: 'progress' + (pct === null ? ' indeterminate' : ''), role: 'progressbar', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': pct ?? undefined },
        el('div', { style: pct !== null ? { width: pct + '%' } : {} })),
      el('div', { class: 'mono small muted', style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }, text: p.currentPath || '' }),
      el('div', { class: 'row', style: { marginTop: '10px' } }, el('button', { class: 'btn danger', type: 'button', onclick: cancelScan }, icon('close'), 'إلغاء الفحص')));
  }

  async function startScan(kind, path) {
    try {
      await api('/api/security/scan', { method: 'POST', body: { kind, path } });
      await loadStatus();
    } catch (e) { toast(e.message, 'error'); }
  }

  async function cancelScan() {
    await api('/api/security/scan/cancel', { method: 'POST', body: {} }).catch(() => {});
  }

  function schedulePoll() {
    if (pollTimer || stopped) return;
    pollTimer = setTimeout(async () => {
      pollTimer = null;
      if (stopped) return;
      try {
        const before = status?.scan?.status;
        await loadStatus();
        if (before === 'running' && status.scan?.status !== 'running') {
          toast(status.scan.status === 'done' ? `انتهى الفحص: ${status.threats} عنصر يحتاج مراجعة` : 'توقّف الفحص');
          await loadThreats();
        }
      } catch { /* نعيد المحاولة */ }
    }, 1200);
  }
  function clearPoll() { if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; } }

  /* ───────── التهديدات ───────── */
  async function loadThreats() {
    const { threats } = await api('/api/security/threats');
    selected = new Set([...selected].filter(id => threats.some(t => t.id === id)));
    renderThreats(threats);
  }

  function renderThreats(threats) {
    const head = el('div', { class: 'row' }, el('h3', { style: { margin: 0 }, text: 'ما وجدناه' }), el('span', { class: 'grow' }),
      el('span', { class: 'small muted', text: threats.length ? `${threats.length} عنصر` : '' }));
    bulkRefs.quarantine = el('button', { class: 'btn small', type: 'button', onclick: () => act('quarantine', [...selected]) }, icon('download'), 'عزل المحدد');
    bulkRefs.delete = el('button', { class: 'btn small danger', type: 'button', onclick: () => act('delete', [...selected]) }, icon('trash'), 'حذف المحدد');
    bulkRefs.dismiss = el('button', { class: 'btn small ghost', type: 'button', onclick: () => dismiss([...selected]) }, 'تجاهل المحدد');
    const bulk = el('div', { class: 'row', style: { margin: '12px 0' } }, bulkRefs.quarantine, bulkRefs.delete, bulkRefs.dismiss);
    updateBulk();
    const shown = threats.slice(0, MAX_RENDER);
    const list = el('div', { class: 'list' }, shown.map(t => el('div', { class: 'list-item' },
      t.actionable ? el('input', { type: 'checkbox', checked: selected.has(t.id), 'aria-label': 'تحديد ' + t.file, onchange: e => { e.target.checked ? selected.add(t.id) : selected.delete(t.id); updateBulk(); } }) : el('span', { style: { width: '18px' } }),
      el('div', { class: 'grow' },
        el('div', { class: 'row', style: { gap: '6px' } }, el('span', { class: 'pill ' + SEV_CLASS[t.severity], text: SEV_LABEL[t.severity] }), el('span', { class: 'name', text: t.threat }), t.engines.map(e => el('span', { class: 'pill', text: e }))),
        el('div', { class: 'path', text: t.file }),
        el('div', { class: 'small muted', style: { marginTop: '4px' }, text: t.reasons.join(' · ') }))
    )));
    const single = t => el('div', { class: 'row', style: { gap: '6px' } },
      t.actionable ? el('button', { class: 'btn small', type: 'button', onclick: () => act('quarantine', [t.id]) }, 'عزل') : null,
      t.actionable ? el('button', { class: 'btn small danger', type: 'button', onclick: () => act('delete', [t.id]) }, 'حذف') : null,
      el('button', { class: 'btn small ghost', type: 'button', onclick: () => dismiss([t.id]) }, 'تجاهل'));
    // الأزرار الفردية تُضاف مع كل عنصر
    const items = list.querySelectorAll('.list-item');
    shown.forEach((t, i) => items[i]?.querySelector('.grow')?.appendChild(single(t)));
    const body = threats.length
      ? el('div', {}, bulk, list, threats.length > MAX_RENDER ? el('p', { class: 'small muted', text: `يُعرض أول ${MAX_RENDER} عنصر فقط.` }) : null)
      : el('div', { class: 'empty', text: 'لا توجد تهديدات مفتوحة. نشغّل فحصاً سريعاً لمعرفة الحالة الحالية.' });
    clear(threatSlot).appendChild(el('div', { class: 'card' }, head, body));
    updateBulk();
  }

  function updateBulk() {
    const n = selected.size;
    if (bulkRefs.quarantine) { bulkRefs.quarantine.disabled = !n; bulkRefs.quarantine.lastChild.textContent = n ? `عزل المحدد (${n})` : 'عزل المحدد'; }
    if (bulkRefs.delete) { bulkRefs.delete.disabled = !n; bulkRefs.delete.lastChild.textContent = n ? `حذف المحدد (${n})` : 'حذف المحدد'; }
    if (bulkRefs.dismiss) bulkRefs.dismiss.disabled = !n;
  }

  async function act(action, ids) {
    try {
      const pv = await api('/api/security/threats/preview', { method: 'POST', body: { ids, action } });
      const isDelete = action === 'delete';
      const ok = await confirmModal({
        title: isDelete ? `حذف ${pv.count} عنصر نهائياً؟` : `عزل ${pv.count} عنصر؟`,
        body: isDelete ? 'الحذف لا يمكن التراجع عنه. هذه الملفات التي سيتم حذفها:' : 'سيُنقل الملف إلى مخزن العزل داخل خبت ويمكن استعادته لاحقاً. هذه الملفات:',
        items: pv.items.map(i => i.file),
        confirmText: isDelete ? 'حذف نهائياً' : 'عزل',
        danger: isDelete
      });
      if (!ok) return;
      const r = await api('/api/security/threats/apply', { method: 'POST', body: { previewId: pv.previewId } });
      const failed = r.results.filter(x => !x.ok);
      toast(`تم ${isDelete ? 'حذف' : 'عزل'} ${r.done} عنصر${failed.length ? ` · فشل ${failed.length}` : ''}`, failed.length ? 'error' : 'info');
      selected.clear();
      await loadStatus();
      await loadThreats();
      await loadQuarantine();
    } catch (e) { toast(e.message, 'error'); }
  }

  async function dismiss(ids) {
    await api('/api/security/threats/dismiss', { method: 'POST', body: { ids } });
    selected.clear();
    await loadStatus();
    await loadThreats();
  }

  /* ───────── التنظيف ───────── */
  async function renderCleaner() {
    const { categories } = await api('/api/security/clean/categories');
    const picked = new Set(categories.filter(c => c.id !== 'recycle').map(c => c.id));
    const boxes = categories.map(c => el('label', { class: 'check' },
      el('input', { type: 'checkbox', checked: picked.has(c.id), onchange: e => { e.target.checked ? picked.add(c.id) : picked.delete(c.id); } }),
      el('div', {}, el('b', { text: c.title }), el('small', { text: c.desc }))));
    const previewBtn = el('button', { class: 'btn primary', type: 'button', onclick: () => cleanPreview(picked) }, icon('trash'), 'معاينة التنظيف');
    clear(cleanSlot).appendChild(el('div', { class: 'card' },
      el('h3', { text: 'تنظيف الجهاز' }),
      el('p', { class: 'sub', text: 'تُحذف الملفات المؤقتة وذاكرة المتصفحات فقط، ولا تُمس المستندات أو الصور أو التنزيلات. تُعرض الأحجام أولاً.' }),
      el('div', { class: 'grid-2' }, boxes),
      el('div', { class: 'row', style: { marginTop: '14px' } }, previewBtn)));
  }

  async function cleanPreview(picked) {
    if (!picked.size) { toast('اختر فئة واحدة على الأقل', 'error'); return; }
    try {
      const pv = await api('/api/security/clean/preview', { method: 'POST', body: { categories: [...picked] } });
      const lines = pv.categories.map(c => `${c.title}: ${c.count} عنصر · ${fmtBytes(c.bytes)}${c.warnings?.length ? ' — ' + c.warnings[0] : ''}`);
      const ok = await confirmModal({
        title: `تنظيف ${fmtBytes(pv.totalBytes)}؟`,
        body: 'ستُحذف العناصر التالية نهائياً. الملفات المستخدمة حالياً ستُتخطى تلقائياً.',
        items: lines,
        confirmText: 'تنظيف الآن',
        danger: true
      });
      if (!ok) return;
      const r = await api('/api/security/clean/apply', { method: 'POST', body: { previewId: pv.previewId } });
      const removed = r.results.reduce((a, x) => a + (x.removed || 0), 0);
      const failed = r.results.reduce((a, x) => a + (x.failed || 0), 0);
      toast(`تم تحرير ${fmtBytes(r.freedBytes)} · حُذف ${removed} عنصر${failed ? ` · تعذّر ${failed}` : ''}`);
      await loadStatus();
    } catch (e) { toast(e.message, 'error'); }
  }

  /* ───────── العزل ───────── */
  async function loadQuarantine() {
    const { items } = await api('/api/security/quarantine');
    const card = el('div', { class: 'card' },
      el('h3', { text: 'مخزن العزل' }),
      el('p', { class: 'sub', text: 'الملفات المعزولة مشفّرة بالصلاحيات الخاصة بك، ويمكن استعادتها أو حذفها نهائياً.' }),
      items.length
        ? el('div', { class: 'list' }, items.map(i => el('div', { class: 'list-item' },
          el('div', { class: 'grow' },
            el('div', { class: 'name', text: i.threat || 'ملف معزول' }),
            el('div', { class: 'path', text: i.originalPath }),
            el('div', { class: 'small muted', text: `${fmtBytes(i.size)} · ${fmtDate(i.quarantinedAt)}` })),
          el('button', { class: 'btn small', type: 'button', onclick: () => restore(i.id) }, icon('restore'), 'استعادة'),
          el('button', { class: 'btn small danger', type: 'button', onclick: () => purge([i.id]) }, icon('trash'), 'حذف'))))
        : el('div', { class: 'empty', text: 'مخزن العزل فارغ.' }));
    clear(quarSlot).appendChild(card);
  }

  async function restore(id) {
    try {
      const r = await api('/api/security/quarantine/restore', { method: 'POST', body: { id } });
      toast('تمت الاستعادة إلى: ' + r.restoredTo);
      await loadQuarantine();
      await loadStatus();
    } catch (e) { toast(e.message, 'error'); }
  }

  async function purge(ids) {
    try {
      const pv = await api('/api/security/quarantine/preview-purge', { method: 'POST', body: { ids } });
      const ok = await confirmModal({ title: `حذف ${pv.count} ملف نهائياً من العزل؟`, body: 'لن يمكن استعادة هذه الملفات بعد الحذف.', items: pv.items.map(i => i.originalPath), confirmText: 'حذف نهائياً', danger: true });
      if (!ok) return;
      await api('/api/security/quarantine/apply-purge', { method: 'POST', body: { previewId: pv.previewId } });
      toast('تم الحذف النهائي');
      await loadQuarantine();
      await loadStatus();
    } catch (e) { toast(e.message, 'error'); }
  }

  /* ───────── قائمة الهاشات ───────── */
  function renderHashes() {
    const ta = el('textarea', { rows: 4, dir: 'ltr', placeholder: 'sha256 واحد في كل سطر (64 حرفاً)، ويمكن إضافة تعليق بعد #', 'aria-label': 'بصمات SHA-256' });
    const out = el('p', { class: 'small muted', text: '' });
    const go = el('button', { class: 'btn', type: 'button', onclick: async () => {
      if (!ta.value.trim()) return;
      try {
        const r = await api('/api/security/hashes', { method: 'POST', body: { text: ta.value } });
        out.textContent = `أُضيف ${r.added} بصمة جديدة — الإجمالي ${r.total}`;
        ta.value = '';
        await loadStatus();
      } catch (e) { toast(e.message, 'error'); }
    } }, icon('check'), 'استيراد البصمات');
    clear(hashSlot).appendChild(el('details', { class: 'card' },
      el('summary', { style: { cursor: 'pointer', fontWeight: 600 }, text: 'قائمة بصمات مشبوهة (اختياري)' }),
      el('p', { class: 'sub', style: { marginTop: '10px' }, text: 'إن كان لديك قائمة بصمات SHA-256 لبرمجيات خبيثة معروفة (من مصدر موثوق)، ألصقها هنا. أي ملف يطابقها يُعلَّم كخطر عالٍ.' }),
      ta, el('div', { class: 'row', style: { marginTop: '10px' } }, go), out));
  }

  /* ───────── السجل ───────── */
  async function renderAudit() {
    const { entries } = await api('/api/security/audit?limit=60');
    const body = entries.length
      ? el('div', { class: 'list' }, entries.map(e => el('div', { class: 'list-item', style: { fontSize: '13px' } },
        el('div', { class: 'grow' }, el('b', { text: auditLabel(e.action) }), el('span', { class: 'muted', text: ' · ' + (e.file || e.originalPath || e.to || e.kind || e.error || '') }))),
        el('span', { class: 'small muted', text: fmtDate(e.at) })))
      : el('div', { class: 'empty', text: 'لا توجد عمليات بعد.' });
    clear(auditSlot).appendChild(el('details', { class: 'card' },
      el('summary', { style: { cursor: 'pointer', fontWeight: 600 }, text: 'سجل التدقيق' }),
      el('p', { class: 'sub', style: { marginTop: '10px' }, text: 'كل فحص وعزل وحذف وتنظيف يُسجَّل هنا بالتاريخ.' }),
      body));
  }

  const auditLabel = a => ({
    'scan.start': 'بدء فحص', 'scan.finish': 'انتهاء فحص', 'threat.quarantine': 'عزل ملف', 'threat.delete': 'حذف ملف',
    'quarantine.restore': 'استعادة ملف', 'quarantine.purge': 'حذف من العزل', 'clean.apply': 'تنظيف', 'signatures.update': 'تحديث التواقيع', 'hashes.import': 'استيراد بصمات'
  }[a] || a);

  /* ───────── التشغيل ───────── */
  try {
    await loadStatus();
    await loadThreats();
    await renderCleaner();
    await loadQuarantine();
    renderHashes();
    await renderAudit();
  } catch (e) {
    root.appendChild(el('div', { class: 'errbox', role: 'alert', text: e.message }));
  }

  return () => { stopped = true; clearPoll(); };
}

